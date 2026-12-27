//! Existing archive staging/projection/EOF proofs exercise the actual resource+window service; no native source runs.

use culprit_clickhouse_knowledge::evidence::{ClickHouseObservation, ClickhouseFact};

use super::lifecycle::fixture::Fixture;
use super::*;
use culprit_core::{evidence::CommittedRange, telemetry::*, *};
use culprit_model::plan::digest;
use culprit_model::{
    ErrorCode, MeasurementScope, Roster, SourceFailure,
    derived_diagnosis::DerivedDisplayContext,
    error::{ErrorDetail, Result},
    error_detail::{CollectionStop, DeliveryProblem},
    native_counters::{CounterUnit, NativeCounterSample},
    resources::{DataIoAccounting, ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit},
    time::{SourceContinuity, canonical_time},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectedWindowGap, own_rows::Lends};
use culprit_protocol::{
    DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS, DiagnosticLifecycle, IncidentEvidenceAvailability, PublishedResourceRequest,
    PublishedResourceWindow, SampleHistoryDescription, WarehouseWindowGap, WarehouseWindowQuery, WarehouseWindowView,
    WindowNativeClock, WindowPublishedRules, derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE,
};
use std::sync::atomic::Ordering;

async fn fixture() -> (Fixture, WarehouseWindowQuery) {
    let (source, rows) = crate::capture_fixtures::window::case(6, Some("window-original-epoch"));
    let fixture = Fixture::capture(source, rows).await;
    let resources = fixture
        .service
        .resources(&PublishedResourceRequest::default(), EvidenceReadBudget::default(), &CancellationToken::new())
        .await
        .unwrap();
    assert!(resources.discovery_complete);
    let request = WarehouseWindowQuery {
        resource: resources.resources.into_iter().next().unwrap().selector,
        window: PublishedResourceWindow { from: "2020-01-01T06:00:00Z".into(), until: "2020-01-01T08:00:00Z".into() },
        as_of: "2030-01-01T00:00:00Z".into(),
        view: WarehouseWindowView::CompatibleWorkload,
        after: None,
        page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
    };
    (fixture, request)
}

#[tokio::test]
async fn late_native_intervals_are_merged_through_one_session_and_the_real_findings_pipeline() {
    let (fixture, request) = fixture().await;
    let (source, rows) = crate::capture_fixtures::window::case(7, Some("window-original-epoch"));
    let appended = fixture.append_capture(source, rows, 100_001).await;
    let setup_reads = fixture.objects.reads.lock().unwrap().clone();
    assert!(
        appended
            .manifest()
            .batches
            .iter()
            .any(|batch| setup_reads.contains(&format!("payloads/{}.ndjson", batch.sha256))),
        "the genuine archive encoder authenticates canonical originals before this read action starts"
    );
    let read_start = setup_reads.len();
    let before = fixture.objects.snapshot();
    let budget = EvidenceReadBudget::default();
    assert!(budget.recovery_payloads.is_none(), "this action does not opt into native payload hydration");
    let report = fixture.service.window(&request, budget, &CancellationToken::new()).await.unwrap();
    assert!(report.discovery_complete);
    assert_eq!(report.originals.len(), 2);
    assert_eq!(report.workload.analysis().unwrap().sections.len(), 1);
    let section = &report.workload.analysis().unwrap().sections[0];
    assert_eq!(section.inputs.len(), 2);
    assert_eq!(section.observed.from, canonical_time(&request.window.from).unwrap());
    assert_eq!(section.observed.until, canonical_time(&request.window.until).unwrap());
    assert!(section.native_scope_qualified);
    assert!(!section.analysis.findings.is_empty(), "existing rules analyze the genuinely joined native workload");
    assert!(report.gaps.iter().any(|gap| matches!(gap, WarehouseWindowGap::DataWithoutAnalysis)));
    assert!(report.published.is_empty(), "raw-only is explicit, never a fabricated empty Gold result");
    assert_eq!(fixture.objects.snapshot(), before, "window reading cannot acquire a history writer");
    let reads = fixture.objects.reads.lock().unwrap();
    let action_reads = &reads[read_start..];
    assert!(!action_reads.is_empty(), "the action must authenticate the original metadata/projection proofs");
    assert!(
        action_reads.iter().all(|key| !key.starts_with("payloads/")),
        "this read-only action cannot hydrate optional native payloads: {action_reads:?}"
    );
    assert_eq!(report.archive_work.recovery_objects, 0);
    assert_eq!(report.archive_work.recovery_bytes, 0);
}

#[tokio::test]
async fn independent_native_epochs_remain_separate_even_for_one_discovered_resource_route() {
    let (fixture, request) = fixture().await;
    let (source, rows) = crate::capture_fixtures::window::case(7, Some("another-window-epoch"));
    fixture.append_capture(source, rows, 100_001).await;
    let report =
        fixture.service.window(&request, EvidenceReadBudget::default(), &CancellationToken::new()).await.unwrap();
    assert_eq!(report.workload.analysis().unwrap().sections.len(), 2);
    assert!(report.workload.analysis().unwrap().sections.iter().all(|section| section.inputs.len() == 1));
    assert_ne!(
        report.workload.analysis().unwrap().sections[0].scope_id,
        report.workload.analysis().unwrap().sections[1].scope_id
    );
    assert!(
        report
            .workload
            .analysis()
            .unwrap()
            .gaps
            .iter()
            .any(|gap| matches!(gap, CollectedWindowGap::SectionDoesNotCoverWindow { .. }))
    );
}

#[tokio::test]
async fn exact_native_window_filters_an_authenticated_later_interval_without_borrowing_acquisition_time() {
    let (fixture, request) = fixture().await;
    let (source, rows) = crate::capture_fixtures::window::case(12, Some("window-original-epoch"));
    fixture.append_capture(source, rows, 100_001).await;
    let report =
        fixture.service.window(&request, EvidenceReadBudget::default(), &CancellationToken::new()).await.unwrap();
    assert_eq!(report.workload.analysis().unwrap().sections.len(), 1);
    assert_eq!(report.workload.analysis().unwrap().sections[0].inputs.len(), 1);
    assert_eq!(
        report.workload.analysis().unwrap().sections[0].observed.until,
        canonical_time("2020-01-01T07:00:00Z").unwrap()
    );
    assert!(!report.workload.analysis().unwrap().gaps.is_empty());
}

#[tokio::test]
async fn an_unpublished_original_cannot_become_a_healthy_empty_window() {
    let (fixture, request) = fixture().await;
    *fixture.store.publication.lock().unwrap() = None;
    let report =
        fixture.service.window(&request, EvidenceReadBudget::default(), &CancellationToken::new()).await.unwrap();
    assert!(report.workload.analysis().unwrap().sections.is_empty());
    assert!(report.gaps.iter().any(|gap| matches!(gap, WarehouseWindowGap::NoPublishedOriginals)));
    assert!(
        report.workload.analysis().unwrap().gaps.iter().any(|gap| matches!(gap, CollectedWindowGap::NoNativeIntervals))
    );
}

#[tokio::test]
async fn namespace_and_whole_action_budget_refusals_do_not_start_new_read_allowances() {
    let (fixture, mut request) = fixture().await;
    let valid = request.clone();
    request.resource.namespace_id = digest(b"another-independent-recovery-store");
    let before = fixture.store.requests.load(Ordering::SeqCst);
    let error =
        fixture.service.window(&request, EvidenceReadBudget::default(), &CancellationToken::new()).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::DestinationChanged)));
    assert_eq!(fixture.store.requests.load(Ordering::SeqCst), before);
    let budget = EvidenceReadBudget { max_queries: 1, ..Default::default() };
    let error = fixture.service.window(&valid, budget, &CancellationToken::new()).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    assert!(fixture.store.requests.load(Ordering::SeqCst) <= before + 1);
}

#[tokio::test]
async fn cancelled_window_work_closes_the_owned_recovery_read_and_cannot_publish_a_partial_report() {
    let (fixture, request) = fixture().await;
    let before = fixture.objects.snapshot();
    fixture.objects.stall.store(true, Ordering::SeqCst);
    let cancellation = CancellationToken::new();
    let read = fixture.service.window(&request, EvidenceReadBudget::default(), &cancellation);
    let (result, _) = tokio::join!(read, async {
        while fixture.objects.active.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        cancellation.cancel();
    });
    assert_eq!(result.unwrap_err().detail, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
    assert_eq!(fixture.objects.active.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.objects.snapshot(), before);
}

/// Several incidents of one capture have one analysis. It lasts from the first of them to the last, but each incident only
/// from its own first poll to its last one.
#[tokio::test]
async fn an_incident_that_was_over_does_not_get_into_a_window_with_its_neighbours() {
    let scenario = super::incidents::scenario_with_a_longer_analysis().await;
    let service = &scenario.fixture.service;
    let everything = PublishedResourceRequest::default();
    let token = CancellationToken::new();
    let resources = service.resources(&everything, EvidenceReadBudget::default(), &token).await.unwrap();
    let mut query = WarehouseWindowQuery {
        resource: resources.resources[0].selector.clone(),
        window: PublishedResourceWindow { from: "2020-01-01T11:50:00Z".into(), until: "2020-01-01T12:10:00Z".into() },
        as_of: scenario.request.recorded_before.clone(),
        view: WarehouseWindowView::CompatibleWorkload,
        after: None,
        page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
    };
    let during = service.window(&query, IncidentRequest::default_budget(), &token).await.unwrap();
    assert!(!during.incidents.incidents.is_empty());
    query.window =
        PublishedResourceWindow { from: "2020-01-01T12:30:00Z".into(), until: "2020-01-01T12:40:00Z".into() };
    let after = service.window(&query, IncidentRequest::default_budget(), &token).await.unwrap();
    assert!(!after.published.is_empty(), "the analysis has a part of this window");
    assert_eq!(after.incidents.incidents.len(), 0);
}

#[tokio::test]
async fn selected_gold_reopens_exact_ancestry_and_keeps_resolved_history_without_manufacturing_runtime() {
    let scenario = super::incidents::scenario().await;
    let fixture = &scenario.fixture;
    let resources = fixture
        .service
        .resources(&PublishedResourceRequest::default(), EvidenceReadBudget::default(), &CancellationToken::new())
        .await
        .unwrap();
    let query = WarehouseWindowQuery {
        resource: resources.resources[0].selector.clone(),
        window: PublishedResourceWindow { from: scenario.request.from.clone(), until: scenario.request.until.clone() },
        as_of: scenario.request.recorded_before.clone(),
        view: WarehouseWindowView::CompatibleWorkload,
        after: None,
        page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
    };
    let before = fixture.objects.snapshot();
    let report =
        fixture.service.window(&query, IncidentRequest::default_budget(), &CancellationToken::new()).await.unwrap();
    assert!(report.discovery_complete);
    assert!(!report.published.is_empty());
    assert!(report.incidents.history.entries.iter().any(|entry| entry.lifecycle == DiagnosticLifecycle::Resolved));
    assert!(
        report
            .incidents
            .relationships
            .iter()
            .all(|link| link.availability == IncidentEvidenceAvailability::Authenticated)
    );
    assert!(!report.incidents.incidents.is_empty());
    assert!(
        report.workload.analysis().unwrap().sections.is_empty(),
        "native activity is not manufactured into query runtime intervals"
    );
    assert!(
        report.published.iter().any(|analysis| !analysis.native_window_qualified),
        "unplaced native input clocks remain explicit"
    );
    assert!(report.published.iter().all(|analysis| matches!(analysis.rules, WindowPublishedRules::OtherRules { .. })));
    assert_eq!(fixture.objects.snapshot(), before);
}

#[test]
fn window_query_and_clock_qualification_require_explicit_utc_without_acquisition_substitution() {
    let clock = WindowNativeClock::from_bounds("2020-01-01T06:00:00Z", "2020-01-01T06:00:00Z", false);
    let window = PublishedResourceWindow { from: "2020-01-01T06:00:00Z".into(), until: "2020-01-01T07:00:00Z".into() };
    assert_eq!(clock.overlaps(&window).unwrap(), Some(true));
    assert_eq!(WindowNativeClock::Unknown.overlaps(&window).unwrap(), None);
    let offset_free = WindowNativeClock::from_bounds("2020-01-01T06:00:00", "2020-01-01T06:00:00", false);
    assert_eq!(offset_free.overlaps(&window).unwrap(), None);
    let after = WindowNativeClock::from_bounds(&window.until, "2020-01-01T08:00:00Z", true);
    assert_eq!(after.overlaps(&window).unwrap(), Some(false));
}

#[tokio::test]
async fn cpu_interpretation_awaits_its_one_owner_and_withholds_a_result_after_cancellation() {
    let (fixture, _) = fixture().await;
    let cancellation = CancellationToken::new();
    let mut session = fixture.service.session(EvidenceReadBudget::default(), &cancellation).unwrap();
    let active = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started = active.clone();
    let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_finished = finished.clone();
    let before = fixture.store.requests.load(Ordering::SeqCst);
    let task = session.analyze(move |fence| {
        started.store(true, Ordering::SeqCst);
        while fence.check().is_ok() {
            std::thread::yield_now();
        }
        worker_finished.store(true, Ordering::SeqCst);
        Ok(42u32)
    });
    let (result, _) = tokio::join!(task, async {
        while !active.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        cancellation.cancel();
    });
    assert!(finished.load(Ordering::SeqCst), "the admitted CPU owner settles before the action returns");
    assert_eq!(result.unwrap_err().detail, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
    assert_eq!(
        fixture.store.requests.load(Ordering::SeqCst),
        before,
        "pure interpretation makes no warehouse/source call"
    );
}

#[derive(Clone, Copy)]
enum PublishedCase {
    Genuine,
    Warning,
    ForgedPosition,
    ConflictingBody,
}
async fn current_findings(fixture: &Fixture) -> DerivedDiagnosis {
    let token = CancellationToken::new();
    let mut session = fixture.service.session(IncidentRequest::default_budget(), &token).unwrap();
    let original = session
        .read(
            &fixture.request.range_id,
            &[
                EvidenceFamily::QueryRuntime,
                EvidenceFamily::QueryWaits,
                EvidenceFamily::QueryDefinitions,
                EvidenceFamily::PlanDefinitions,
            ],
        )
        .await
        .unwrap();
    let synthesizer = crate::ChecksSynthesizer::new_in(
        std::sync::Arc::new(culprit_core::analysis::Pipeline::builtin()),
        culprit_core::retained_synthesis::checks_synthesis::BUILTIN_RULES_VERSION,
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let display =
        DerivedDisplayContext { connection_alias: "window-source".into(), environment: None, database_name: None };
    let diagnosis = synthesizer.synthesize_captures(&original, &[], original.collected_until(), &display).unwrap();
    assert!(!diagnosis.findings.is_empty(), "the actual installed pure rules produce this controlled finding");
    diagnosis
}
async fn publish_current_findings(fixture: &Fixture, sequence: u64, case: PublishedCase) {
    let mut diagnosis = current_findings(fixture).await;
    if matches!(case, PublishedCase::ForgedPosition) {
        // Keep all declared positions distinct so only comparison with the original can reject this receipt.
        let reference = diagnosis.findings[0]
            .inputs
            .iter_mut()
            .max_by_key(|input| input.row_ordinal)
            .expect("canonical finding has row evidence");
        reference.row_ordinal = reference.row_ordinal.checked_add(1).unwrap();
        assert!(reference.is_valid(), "the forged row pointer is structurally valid, but not authenticated");
    }
    if matches!(case, PublishedCase::Warning) {
        assert!(diagnosis.findings.len() > 1, "only one of them is the warning");
        diagnosis.findings[0].finding.facts.outlook = Some(culprit_model::outlook::Outlook::WaitsForEachOther {
            waited_ms: 429_000.0,
            elapsed_ms: 1_373_000.0,
            hours: 24,
            read: 23,
        });
    }
    if matches!(case, PublishedCase::ConflictingBody) {
        diagnosis.findings[0].finding.caveats.push("Conflicting imported interpretation.".into());
    }
    let observed = observed_source(fixture).await;
    publish_analysis(fixture, observed, diagnosis, sequence).await;
}
/// Of the history that every test begins with.
async fn observed_source(fixture: &Fixture) -> CollectionDescription {
    let token = CancellationToken::new();
    let mut session = fixture.service.session(EvidenceReadBudget::default(), &token).unwrap();
    session.read(&fixture.request.range_id, &[EvidenceFamily::QueryRuntime]).await.unwrap().source().clone()
}
/// The analysis is about the database of `observed`.
fn analysis_source(observed: CollectionDescription, diagnosis: &DerivedDiagnosis) -> CollectionDescription {
    diagnosis.validate().unwrap();
    CollectionDescription {
        source: DERIVED_DIAGNOSIS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::DerivedDiagnosis(Box::new(diagnosis.description.clone())),
        ..observed
    }
}

async fn publish_analysis(
    fixture: &Fixture,
    observed: CollectionDescription,
    diagnosis: DerivedDiagnosis,
    sequence: u64,
) -> CommittedRange {
    let source = analysis_source(observed, &diagnosis);
    fixture.append_capture(source, diagnosis.into_records().collect(), sequence).await
}

#[tokio::test]
async fn a_window_of_published_answers_says_how_much_collected_history_nobody_analyzed() {
    let (fixture, mut request) = fixture().await;
    let (source, rows) = crate::capture_fixtures::window::case(7, Some("window-original-epoch"));
    fixture.append_capture(source, rows, 100_100).await;
    request.view = WarehouseWindowView::PublishedAnswers;
    let unanalyzed = async |request: &WarehouseWindowQuery| {
        let budget = IncidentRequest::default_budget();
        let report = fixture.service.window(request, budget, &CancellationToken::new()).await.unwrap();
        let count = report.gaps.iter().find_map(|gap| match gap {
            WarehouseWindowGap::UnanalyzedIntervals { intervals } => Some(*intervals),
            _ => None,
        });
        (report.published.len(), count)
    };
    assert_eq!(unanalyzed(&request).await, (0, Some(2)));
    publish_current_findings(&fixture, 100_001, PublishedCase::Genuine).await;
    assert_eq!(unanalyzed(&request).await, (1, Some(1)), "the analysis covers one hour of two");
    request.window = crate::capture_fixtures::window::window(6, 7);
    assert_eq!(unanalyzed(&request).await, (1, None));
}

#[tokio::test]
async fn early_warnings_are_read_without_the_other_findings_and_none_is_only_said_if_somebody_looked() {
    let read = async |fixture: &Fixture, request: &WarehouseWindowQuery| {
        let budget = IncidentRequest::default_budget();
        fixture.service.window(request, budget, &CancellationToken::new()).await.unwrap()
    };
    let none = culprit_model::t!("window.reader.no_warnings");
    let nobody_looked = |report: &WarehouseWindowReport| {
        report.gaps.iter().any(|gap| matches!(gap, WarehouseWindowGap::DataWithoutAnalysis))
    };
    let (healthy, mut request) = fixture().await;
    request.view = WarehouseWindowView::EarlyWarnings;
    let report = read(&healthy, &request).await;
    assert!(nobody_looked(&report) && !report.qualifications.contains(&none));

    publish_current_findings(&healthy, 100_001, PublishedCase::Genuine).await;
    let report = read(&healthy, &request).await;
    assert!(report.published.is_empty() && !nobody_looked(&report));
    assert!(!report.qualifications.contains(&none), "the second hour of this window hasn't arrived");
    request.window = crate::capture_fixtures::window::window(6, 7);
    let report = read(&healthy, &request).await;
    assert!(report.qualifications.contains(&none), "{:?}", report.qualifications);

    let (warned, mut request) = fixture().await;
    publish_current_findings(&warned, 100_001, PublishedCase::Warning).await;
    request.view = WarehouseWindowView::EarlyWarnings;
    let report = read(&warned, &request).await;
    let [analysis] = &report.published[..] else { panic!("{} analyses", report.published.len()) };
    let [warning] = &analysis.findings[..] else { panic!("{} findings", analysis.findings.len()) };
    assert!(warning.finding.finding.facts.outlook.is_some() && analysis.changes.is_empty());
    assert!(!report.qualifications.contains(&none));
    request.view = WarehouseWindowView::PublishedAnswers;
    let all = read(&warned, &request).await;
    assert!(all.published[0].findings.len() > 1, "the answers still show everything");
}

#[tokio::test]
async fn actual_published_findings_and_raw_window_analysis_reuse_the_same_authenticated_input() {
    let (fixture, request) = fixture().await;
    publish_current_findings(&fixture, 100_001, PublishedCase::Genuine).await;
    let before = fixture.objects.snapshot();
    let report =
        fixture.service.window(&request, IncidentRequest::default_budget(), &CancellationToken::new()).await.unwrap();
    let published = report.published.iter().find(|analysis| !analysis.findings.is_empty()).unwrap();
    assert!(published.read_complete);
    assert!(published.native_window_qualified);
    assert!(matches!(published.rules, WindowPublishedRules::MatchesCurrentBuiltin));
    assert_eq!(report.workload.analysis().unwrap().sections.len(), 1);
    assert!(report.gaps.iter().all(|gap| !matches!(gap, WarehouseWindowGap::UnanalyzedIntervals { .. })));
    assert_eq!(fixture.objects.snapshot(), before);
    // The text says how many rows have no link, and where a very long statement is.
    let mut report = report;
    let text =
        |report: &_| crate::presentation::native::window(report, &culprit_portable_roster::builtin_roster()).unwrap();
    let note = "This finding rests on 44 more original rows that have no link.";
    let in_original = "The SQL is too long to be saved here. Its full text is in the original row.";
    assert!(!text(&report).contains(note));
    assert!(!text(&report).contains(in_original));
    let published = report.published.iter_mut().find(|analysis| !analysis.findings.is_empty()).unwrap();
    let finding = &mut published.findings[0].finding;
    finding.unlinked_inputs = std::num::NonZeroU32::new(44);
    let reason = culprit_model::plan::PayloadUnavailable::KeptInOriginal;
    let mut texts = finding.case.participants.entries.iter_mut().flat_map(|participant| participant.texts_mut());
    *texts.next().expect("the statement") = culprit_model::plan::DefinitionPayload::Unavailable { reason };
    drop(texts);
    assert!(text(&report).contains(note));
    assert!(text(&report).contains(in_original));
}

#[tokio::test]
async fn a_canonically_published_finding_cannot_substitute_another_original_row_position() {
    let (fixture, request) = fixture().await;
    publish_current_findings(&fixture, 100_001, PublishedCase::ForgedPosition).await;
    let before = fixture.objects.snapshot();
    let error = fixture
        .service
        .window(&request, IncidentRequest::default_budget(), &CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    assert_eq!(fixture.objects.snapshot(), before);
}

#[tokio::test]
async fn a_changed_immutable_manifest_shows_nothing_of_its_capture_and_is_counted() {
    let (fixture, request) = fixture().await;
    fixture.objects.corrupt_manifest();
    let report =
        fixture.service.window(&request, EvidenceReadBudget::default(), &CancellationToken::new()).await.unwrap();
    assert!(report.originals.is_empty() && report.published.is_empty());
    assert!(report.workload.analysis().is_none_or(|analysis| analysis.sections.is_empty()));
    assert!(!report.discovery_complete);
    let damaged = report.gaps.iter().filter_map(|gap| match gap {
        WarehouseWindowGap::DamagedRows { damaged } => Some(damaged.rows),
        _ => None,
    });
    assert_eq!(damaged.collect::<Vec<_>>(), [1]);
    let text = crate::presentation::native::window(&report, &culprit_portable_roster::builtin_roster()).unwrap();
    assert!(text.contains("1 row of the archive is damaged and isn't shown here."), "{text}");
}

#[tokio::test]
async fn public_window_future_keeps_archive_and_analysis_state_in_its_owned_heap_frame() {
    let (fixture, request) = fixture().await;
    let cancellation = CancellationToken::new();
    let before = fixture.store.requests.load(Ordering::SeqCst);
    let read = fixture.service.window(&request, EvidenceReadBudget::default(), &cancellation);
    assert!(
        std::mem::size_of_val(&read) <= 4096,
        "nested canonical readers must not inflate every client caller's stack"
    );
    drop(read);
    assert_eq!(
        fixture.store.requests.load(Ordering::SeqCst),
        before,
        "an unpolled capability makes no native/warehouse call"
    );
}

#[tokio::test]
async fn identical_complete_gold_copies_retain_both_receipts_without_multiplying_findings() {
    let (fixture, request) = fixture().await;
    publish_current_findings(&fixture, 100_001, PublishedCase::Genuine).await;
    publish_current_findings(&fixture, 100_002, PublishedCase::Genuine).await;
    let report =
        fixture.service.window(&request, IncidentRequest::default_budget(), &CancellationToken::new()).await.unwrap();
    assert_eq!(report.published.len(), 1);
    assert_eq!(report.published[0].copies.len(), 2);
    assert_ne!(report.published[0].copies[0], report.published[0].copies[1]);
    assert_eq!(report.published[0].findings.len(), report.published[0].context.description.counts.findings as usize);
}

#[tokio::test]
async fn conflicting_complete_imports_with_the_same_analysis_identity_are_not_ranked_by_arrival() {
    let (fixture, request) = fixture().await;
    publish_current_findings(&fixture, 100_001, PublishedCase::Genuine).await;
    publish_current_findings(&fixture, 100_002, PublishedCase::ConflictingBody).await;
    let error = fixture
        .service
        .window(&request, IncidentRequest::default_budget(), &CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Conflict)));
}

#[tokio::test]
async fn dropped_window_caller_cannot_release_the_original_read_slot_before_its_cpu_owner_settles() {
    let (fixture, _) = fixture().await;
    let fixture = Arc::new(fixture);
    let gate = Arc::new(tokio::sync::Semaphore::new(1));
    let permit = crate::evidence::EvidenceReadPermit::from(gate.clone().acquire_owned().await.unwrap());
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let settled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_settled = settled.clone();
    let reading = fixture.clone();
    let before = fixture.store.requests.load(Ordering::SeqCst);
    let task = tokio::spawn(async move {
        let cancellation = CancellationToken::new();
        let mut session =
            reading.service.session(EvidenceReadBudget::default(), &cancellation).unwrap().retaining(Some(permit));
        session
            .analyze(move |_| {
                entered.send(()).unwrap();
                released.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
                worker_settled.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), started).await.unwrap().unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(gate.available_permits(), 0, "the dropped awaiter cannot release the actual worker's slot");
    assert!(gate.clone().try_acquire_owned().is_err());
    assert!(!settled.load(Ordering::SeqCst));
    release.send(()).unwrap();
    let _next =
        tokio::time::timeout(std::time::Duration::from_secs(2), gate.clone().acquire_owned()).await.unwrap().unwrap();
    assert!(settled.load(Ordering::SeqCst));
    assert_eq!(
        fixture.store.requests.load(Ordering::SeqCst),
        before,
        "this is the actual pure CPU owner, with no read"
    );
}

#[tokio::test(start_paused = true)]
async fn started_cpu_uses_the_original_action_deadline_and_cannot_publish_after_it_expires() {
    let (fixture, _) = fixture().await;
    let cancellation = CancellationToken::new();
    let budget = EvidenceReadBudget { timeout_ms: 100, ..Default::default() };
    let mut session = fixture.service.session(budget, &cancellation).unwrap();
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let settled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_settled = settled.clone();
    let before = fixture.store.requests.load(Ordering::SeqCst);
    let work = session.analyze(move |_| {
        entered.send(()).unwrap();
        released.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        worker_settled.store(true, Ordering::SeqCst);
        Ok(42)
    });
    let (result, _) = tokio::join!(work, async {
        started.await.unwrap();
        tokio::time::advance(std::time::Duration::from_millis(100)).await;
        assert!(!settled.load(Ordering::SeqCst));
        release.send(()).unwrap();
    });
    assert!(settled.load(Ordering::SeqCst), "timeout refuses publication only after the admitted worker settles");
    assert_eq!(result.unwrap_err().detail, Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut)));
    assert_eq!(fixture.store.requests.load(Ordering::SeqCst), before);
}

#[tokio::test]
async fn concurrent_caller_languages_reach_the_same_owned_cpu_boundary_without_process_language_mutation() {
    async fn render(code: &str) -> (String, String) {
        let (fixture, _) = fixture().await;
        let cancellation = CancellationToken::new();
        culprit_model::i18n::scope_async(code, async {
            let mut session = fixture.service.session(EvidenceReadBudget::default(), &cancellation).unwrap();
            session
                .analyze(|_| {
                    Ok((culprit_model::i18n::current().code.clone(), culprit_model::t!("core.changes.unavailable")))
                })
                .await
                .unwrap()
        })
        .await
    }
    let expected = |code| culprit_model::i18n::scope(code, || culprit_model::t!("core.changes.unavailable"));
    let (french, english) = tokio::join!(render("fr"), render("en"));
    assert_ne!(expected("fr"), expected("en"), "this catalog pin must exercise translated text");
    assert_eq!(french, ("fr".into(), expected("fr")));
    assert_eq!(english, ("en".into(), expected("en")));
    assert_eq!(render("en").await, english, "a reused blocking thread must restore its scoped language");
}

#[tokio::test]
async fn window_telemetry_projects_authenticated_resource_samples_within_compatible_workload_action() {
    let (fixture, request) = fixture().await;
    let (base_source, _) = crate::capture_fixtures::window::case(6, Some("window-original-epoch"));
    let resource_source = CollectionDescription {
        partition: base_source.partition,
        target: base_source.target,
        source: "native-resources".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::retained_samples(SampleHistoryDescription {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:15:00Z".into(),
            observed_at: "2020-01-01T06:16:00Z".into(),
            available_from: Some("2020-01-01T05:55:00Z".into()),
            available_until: Some("2020-01-01T06:15:30Z".into()),
            expected_samples: 2,
            nominal_period_ms: Some(15_000),
        }),
    };
    let make_sample = |at: &str, cpu: f64, mem: f64| {
        TelemetryRecord::from(ResourceMeasurement {
            data_io_accounting: DataIoAccounting::DataFiles,
            at: at.into(),
            replica_id: None,
            replica_role: None,
            metrics: vec![
                ResourceMetricSample {
                    key: "cpu".into(),
                    unit: ResourceUnit::Percent,
                    scope: MeasurementScope::Database,
                    statistic: ResourceStatistic::Mean,
                    period_ms: Some(15_000),
                    limit_basis: ResourceLimitBasis::DatabaseLimit,
                    value: Some(cpu),
                },
                ResourceMetricSample {
                    key: "memory".into(),
                    unit: ResourceUnit::Percent,
                    scope: MeasurementScope::Database,
                    statistic: ResourceStatistic::Mean,
                    period_ms: Some(15_000),
                    limit_basis: ResourceLimitBasis::DatabaseLimit,
                    value: Some(mem),
                },
            ],
        })
    };
    fixture
        .append_capture(
            resource_source,
            vec![make_sample("2020-01-01T06:05:00Z", 74.5, 68.0), make_sample("2020-01-01T06:00:15Z", 42.0, 64.0)],
            100_050,
        )
        .await;
    let report =
        fixture.service.window(&request, EvidenceReadBudget::default(), &CancellationToken::new()).await.unwrap();
    let telemetry = report.telemetry.as_ref().expect("resource samples populate window telemetry");
    assert_eq!(telemetry.resources.len(), 1);
    assert!(telemetry.resources[0].read_complete);
    assert_eq!(telemetry.resources[0].samples.len(), 2);
    assert_eq!(telemetry.resources[0].samples[0].at, canonical_time("2020-01-01T06:00:15Z").unwrap());
    assert_eq!(telemetry.resources[0].samples[0].cpu_pct, Some(42.0));
    assert_eq!(telemetry.resources[0].samples[1].at, canonical_time("2020-01-01T06:05:00Z").unwrap());
    assert_eq!(telemetry.resources[0].samples[1].cpu_pct, Some(74.5));
    assert_eq!(telemetry.resources[0].samples[1].memory_pct, Some(68.0));
}

mod archive_size;
mod volume;

mod workload;

mod missing;

mod placement;

mod clients;

mod comparison;

mod artifacts;

mod jobs;

async fn open_clickhouse_window(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    roster: Roster,
) -> Result<WarehouseWindowReport> {
    open_window(source, rows, roster, ["2025-01-01T11:45:00Z", "2025-01-01T12:02:00Z"]).await
}

async fn open_window(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    roster: Roster,
    window: [&str; 2],
) -> Result<WarehouseWindowReport> {
    let [from, until] = window.map(String::from);
    let mut fixture = Fixture::capture_collected(source, rows, [&until, &until]).await;
    let budget = EvidenceReadBudget::default();
    let cancel = CancellationToken::new();
    let resources = fixture.service.resources(&PublishedResourceRequest::default(), budget, &cancel).await.unwrap();
    let request = WarehouseWindowQuery {
        resource: resources.resources.into_iter().next().unwrap().selector,
        window: PublishedResourceWindow { from, until },
        as_of: "2030-01-01T00:00:00Z".into(),
        view: WarehouseWindowView::CompatibleWorkload,
        after: None,
        page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
    };
    fixture.service.set_test_roster(std::sync::Arc::new(roster));
    fixture.service.window(&request, budget, &cancel).await
}

#[tokio::test]
async fn clickhouse_window_opens_a_successful_execution_from_an_archived_family() {
    let (source, rows) = crate::capture_fixtures::clickhouse::clickhouse_failure_with_family();
    let roster = culprit_portable_roster::builtin_roster();
    let report = open_clickhouse_window(source, rows, roster).await.unwrap();
    let captures = report.telemetry.unwrap().recorded;
    assert_eq!(captures.len(), 1);
    let sample = captures[0]
        .facts
        .iter()
        .find_map(|fact| match Lends::<ClickhouseFact>::lend(fact)?.observation()? {
            ClickHouseObservation::QueryFamily(family) => family.resources.as_ref()?.examples.first(),
            _ => None,
        })
        .unwrap();
    assert_eq!(sample.focus.query_id, "successful-insert");
    assert_eq!(sample.endpoint.as_deref(), Some("checkout"));
    assert_eq!(sample.profile.get("SelectedMarks"), Some(&2));
}

#[tokio::test]
async fn a_window_says_which_read_it_could_not_explain() {
    use crate::capture_fixtures::{memory_clerks, storage};
    // Memory clerks belong to a server, so nobody can explain them in a capture of one database.
    let clerks = memory_clerks::memory_clerk_evidence(memory_clerks::MemoryClerkCase::Exact);
    for ((source, rows), explained) in [(storage::storage_evidence(storage::StorageCase::Exact), 1), (clerks, 0)] {
        let roster = culprit_portable_roster::builtin_roster();
        let window = ["2020-01-01T11:45:00Z", "2020-01-01T12:15:00Z"];
        let report = open_window(source, rows, roster, window).await.unwrap();
        let told = report.telemetry.map_or(0, |telemetry| telemetry.engine_reports.len());
        let unexplained = |gap: &&WarehouseWindowGap| matches!(gap, WarehouseWindowGap::UnsupportedOriginal { .. });
        assert_eq!((told, report.gaps.iter().filter(unexplained).count()), (explained, 1 - explained));
    }
}

/// Whoever looks at a period learns that a node had no memory left, or that nobody could see it.
#[tokio::test]
async fn a_window_says_what_the_nodes_of_a_cluster_had_left_or_why_nobody_knows() {
    use crate::capture_fixtures::yugabyte_nodes::{NODE, Node, OTHER_NODE, node_reading};
    let nodes = [Node(NODE, 1 << 30, 0.97), Node(OTHER_NODE, 9 << 30, 0.25)];
    let refused = SourceFailure::coded(ErrorCode::PermissionDenied, &["yb_db_admin"]);
    for (read, said, measured) in [
        (Ok(&nodes[..]), ["Node {node} had the least memory left at", "1.0 GB of its 16.0 GB", "97% in use"], 2),
        (Err(refused), ["One of these reads found no node", "yb_db_admin", ""], 0),
    ] {
        let (source, rows) = node_reading(["2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z"], read);
        let roster = culprit_portable_roster::builtin_roster();
        let window = ["2020-01-01T11:45:00Z", "2020-01-01T12:15:00Z"];
        let report = open_window(source, rows, roster, window).await.unwrap();
        let telemetry = report.telemetry.as_ref().unwrap();
        let [reading] = &telemetry.recorded[..] else { panic!("{}", telemetry.recorded.len()) };
        let [EngineFact::Yugabyte(fact)] = &reading.facts[..] else { panic!("one fact for each reading") };
        assert_eq!(fact.node_resources().unwrap().nodes.len(), measured);
        // The app gets the sentences as they are, and the terminal prints the same ones.
        let text = crate::presentation::native::window(&report, &culprit_portable_roster::builtin_roster()).unwrap();
        for part in said.map(|part| part.replace("{node}", NODE)) {
            assert!(
                telemetry.machines.iter().any(|said| said.text().contains(&part)),
                "{part}: {:#?}",
                telemetry.machines
            );
            assert!(text.contains(&part), "{part}: {text}");
        }
    }
}

fn backlog_gauge(scope: MeasurementScope) -> ObservationBody {
    ObservationBody::CounterSample(NativeCounterSample::gauge(
        "backlog",
        3,
        CounterUnit::Count,
        scope,
        "jobs",
        "pending",
    ))
}

#[test]
fn a_database_gauge_cannot_be_sealed_with_a_server_envelope() {
    let (source, mut rows) = crate::capture_fixtures::clickhouse::clickhouse_failure_with_family();
    let TelemetryRecord::Operational(row) = &mut rows[0] else { unreachable!() };
    assert_eq!(row.scope, MeasurementScope::Server);
    row.body = backlog_gauge(MeasurementScope::Database);
    let error = rows[0].validate_retained_native_row(&source).unwrap_err();
    assert_eq!(error.diagnostic().and_then(|d| d.locator_in_test()), Some("telemetry.export.normalized_record_valid"));
}

#[tokio::test]
async fn clickhouse_window_requires_the_declared_observation_from_every_original_row() {
    let (source, mut rows) = crate::capture_fixtures::clickhouse::clickhouse_failure_with_family();
    let TelemetryRecord::Operational(row) = &mut rows[0] else { unreachable!() };
    row.body = backlog_gauge(row.scope);
    assert!(row.is_valid(), "the envelope alone must allow this unrelated observation");
    let error = open_clickhouse_window(source, rows, culprit_portable_roster::builtin_roster()).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}

#[tokio::test]
async fn clickhouse_window_refuses_families_that_disagree_on_the_captured_population() {
    let (mut source, mut rows) = crate::capture_fixtures::clickhouse::clickhouse_failure_with_family();
    let mut second = crate::capture_fixtures::clickhouse::observed(rows.last().unwrap()).unwrap().clone();
    let ClickHouseObservation::QueryFamily(family) = &mut second else { unreachable!() };
    family.family = "941123".into();
    family.resources = None;
    family.population.executions += 1;
    let declared_source = second.source_name();
    rows.push(TelemetryRecord::Operational(Observation::sample(
        declared_source,
        second.identity().key().unwrap(),
        ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(ClickhouseFact::Observation(Box::new(
            second,
        )))),
    )));
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.records += 1;
    snapshot.sources.iter_mut().find(|row| row.source == declared_source).unwrap().records += 1;
    let full = culprit_portable_roster::builtin_roster();
    let excluding = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
    let full_error = open_clickhouse_window(source.clone(), rows.clone(), full).await.unwrap_err();
    let excluded_error = open_clickhouse_window(source, rows, excluding).await.unwrap_err();
    assert_eq!(full_error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    assert_eq!(serde_json::to_value(excluded_error).unwrap(), serde_json::to_value(full_error).unwrap());
}

#[tokio::test]
async fn clickhouse_window_refuses_a_qualified_capture_under_an_excluding_roster() {
    let (source, rows) = crate::capture_fixtures::clickhouse::clickhouse_failure_with_family();
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
    let expected = roster.require(&source.target.engine()).unwrap_err();
    let refused = open_clickhouse_window(source, rows, roster).await.unwrap_err();
    assert_eq!(serde_json::to_value(refused).unwrap(), serde_json::to_value(expected).unwrap());
}
