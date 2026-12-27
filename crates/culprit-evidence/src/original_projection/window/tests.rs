use super::{NativeInterval, WindowRequest, revisions::Candidates};
use crate::original_projection::tests::receipt;
use culprit_model::{TelemetryInterval, error_detail::CollectionStop};
use culprit_protocol::{
    CapturedRange, CollectedWindowGap, MAX_COLLECTED_WINDOW_ROWS, PublishedResourceWindow, TelemetryRange,
};

use super::{DeliveryProblem, admit_input};

#[test]
fn pure_input_byte_admission_counts_the_whole_scalar_and_refuses_without_a_native_or_archive_owner() {
    let value = "private-input-canary".repeat(100);
    let mut remaining = 128;
    let error = admit_input(&value, &mut remaining).unwrap_err();
    assert_eq!(error.detail, DeliveryProblem::Capacity.error().detail);
    assert_eq!(remaining, 128);
    assert!(!serde_json::to_string(&error).unwrap().contains("private-input-canary"));
}

const START: &str = "2026-03-01T04:00:00Z";
const END: &str = "2026-03-01T05:00:00Z";

fn window() -> PublishedResourceWindow {
    PublishedResourceWindow { from: START.into(), until: END.into() }
}

fn native(from: &str, until: &str, qualified: bool) -> NativeInterval {
    let interval = TelemetryInterval { native_id: "interval-A".into(), from: from.into(), until: until.into() };
    NativeInterval {
        captured: CapturedRange { scope_id: "a".repeat(64), range: TelemetryRange::NativeInterval { interval } },
        qualified,
    }
}

#[test]
fn same_owner_uses_numeric_epoch_then_sequence_and_counts_each_receipt_once() {
    let old = receipt("first", "owner", "9", "999");
    let later = receipt("second", "owner", "10", "9");
    let newest = receipt("third", "owner", "10", "10");
    let mut group = Candidates::default();
    let bounds = window().bounds().unwrap();
    for (index, original) in [&newest, &later, &old, &newest].into_iter().enumerate() {
        group.include(index, original, true, Some(native(START, END, true)), &bounds).unwrap();
    }
    let selection = group.select(&|| Ok(())).unwrap();
    assert_eq!(selection.selected, [0]);
    assert!(selection.gaps.is_empty());
    assert_eq!(selection.superseded.len(), 2);
    assert_eq!(selection.superseded[0].previous, later);
    assert_eq!(selection.superseded[1].previous, old);
    assert!(selection.superseded.iter().all(|change| change.selected == newest));
}

#[test]
fn tied_positions_different_outboxes_or_changed_bounds_retain_both_receipts_as_ambiguous() {
    let first = receipt("first", "owner", "1", "1");
    let bounds = window().bounds().unwrap();
    for (second, from) in [
        (receipt("tie", "owner", "1", "1"), START),
        (receipt("other", "other-owner", "1", "2"), START),
        (receipt("changed", "owner", "1", "2"), "2026-03-01T04:00:00.001Z"),
    ] {
        let mut group = Candidates::default();
        group.include(0, &first, true, Some(native(START, END, true)), &bounds).unwrap();
        group.include(1, &second, true, Some(native(from, END, true)), &bounds).unwrap();
        let selection = group.select(&|| Ok(())).unwrap();
        assert_eq!(selection.selected, [0, 1]);
        assert!(selection.superseded.is_empty());
        let [CollectedWindowGap::AmbiguousRevision { originals }] = selection.gaps.as_slice() else { panic!() };
        assert_eq!(originals, &[first.clone(), second]);
    }
}

#[test]
fn unqualified_receipts_keep_distinct_membership_and_exact_edges_have_zero_overlap() {
    let first = receipt("first", "owner", "1", "1");
    let second = receipt("second", "owner", "1", "2");
    let earlier = receipt("earlier", "owner", "1", "3");
    let later = receipt("later", "owner", "1", "4");
    let mut group = Candidates::default();
    let bounds = window().bounds().unwrap();
    for (index, original) in [&first, &second].into_iter().enumerate() {
        group.include(index, original, true, Some(native(START, END, false)), &bounds).unwrap();
    }
    group.include(2, &earlier, false, Some(native("2026-03-01T03:00:00Z", START, false)), &bounds).unwrap();
    group.include(3, &later, false, Some(native(END, "2026-03-01T06:00:00Z", false)), &bounds).unwrap();
    let selection = group.select(&|| Ok(())).unwrap();
    assert_eq!(selection.selected, [0, 1]);
    assert!(selection.superseded.is_empty());
    assert!(matches!(
        selection.gaps.as_slice(),
        [CollectedWindowGap::UnqualifiedScope { .. }, CollectedWindowGap::UnqualifiedScope { .. }]
    ));
}

#[test]
fn a_reused_observation_conflicts_even_outside_history_and_scope_must_match_the_receipt() {
    let original = receipt("same", "owner", "1", "1");
    let changed = receipt("same", "owner", "1", "2");
    let bounds = window().bounds().unwrap();
    let mut group = Candidates::default();
    group.include(0, &original, true, None, &bounds).unwrap();
    let error = group.include(1, &changed, true, None, &bounds).unwrap_err();
    assert_eq!(error.detail, DeliveryProblem::Conflict.error().detail);
    let mut foreign = native(START, END, true);
    foreign.captured.scope_id = "c".repeat(64);
    let error = Candidates::default().include(0, &original, true, Some(foreign), &bounds).unwrap_err();
    assert_eq!(error.detail, DeliveryProblem::Integrity.error().detail);
}

#[test]
fn rows_are_charged_across_sources_before_deduplication_and_cancellation_stops_serialization() {
    let rows = vec![0u8; MAX_COLLECTED_WINDOW_ROWS / 2 + 1];
    let inputs = || [&rows, &rows].into_iter().map(|values| (&0u8, values.iter()));
    let failure = WindowRequest::admit(&window(), inputs(), &|| Ok(())).err().unwrap();
    assert_eq!(failure.detail, DeliveryProblem::Capacity.error().detail);
    let visits = std::cell::Cell::new(0);
    let cancelled = WindowRequest::admit(&window(), inputs(), &|| {
        visits.set(visits.get() + 1);
        if visits.get() == 4 {
            return Err(CollectionStop::Cancelled.error());
        }
        Ok(())
    })
    .err()
    .unwrap();
    assert_eq!(visits.get(), 4);
    assert_eq!(cancelled.detail, CollectionStop::Cancelled.error().detail);
}

fn section_input(sequence: &str, from: &str, until: &str) -> culprit_protocol::CollectedWindowInput {
    culprit_protocol::CollectedWindowInput {
        original: receipt(sequence, "owner", "1", sequence),
        interval: TelemetryInterval { native_id: sequence.into(), from: from.into(), until: until.into() },
        runtime_rows: Some(1),
        wait_rows: None,
        read_complete: true,
        queries: Vec::new(),
    }
}

#[test]
fn section_identity_binds_exact_receipts_and_records_both_uncovered_native_edges() {
    use super::{comparison::RULES_VERSION, identity::SectionIdentity};
    use culprit_model::analysis_provenance::{AnalysisOrigin, AnalysisProvenance, PipelineProvenance};
    use culprit_model::derived_diagnosis::CollectedQueryPopulation::Unpartitioned;
    let mut provenance = AnalysisProvenance {
        analyzer: culprit_model::ComponentVersion::unknown("window-section-fixture"),
        pipeline: PipelineProvenance { prepare: vec![], checks: vec![], refine: vec![] },
        extensions: vec![],
        origin: AnalysisOrigin::ArchivedTelemetry,
        collection: None,
        previous_analyzer: None,
        baselines: vec![],
    };
    let left = "2026-03-01T04:00:00.000000001Z";
    let right = "2026-03-01T04:59:59.999999999Z";
    let mut inputs =
        [section_input("1", left, "2026-03-01T04:30:00Z"), section_input("2", "2026-03-01T05:30:00+01:00", right)];
    let identity = SectionIdentity::from_inputs(Unpartitioned, &inputs, &[]).unwrap();
    let mut gaps = Vec::new();
    let id = identity.analysis_id(&provenance, RULES_VERSION, &window(), &mut gaps).unwrap();
    assert_eq!(gaps.len(), 2);
    for (gap, (from, until)) in gaps.iter().zip([(START, left), (right, END)]) {
        let CollectedWindowGap::SectionDoesNotCoverWindow { analysis_id, scope_id, population, window } = gap else {
            panic!()
        };
        assert_eq!(analysis_id, &id);
        assert_eq!(scope_id, &inputs[0].original.source_scope_id);
        assert_eq!(population, &Unpartitioned);
        assert_eq!((window.from.as_str(), window.until.as_str()), (from, until));
    }
    inputs[1].original.manifest_sha256 = "c".repeat(64).into();
    let revised = SectionIdentity::from_inputs(Unpartitioned, &inputs, &[]).unwrap();
    assert_ne!(identity.analysis_key, revised.analysis_key);
    assert_ne!(id, revised.analysis_id(&provenance, RULES_VERSION, &window(), &mut Vec::new()).unwrap());
    provenance.analyzer.version = Some("1.0".into());
    assert_ne!(id, identity.analysis_id(&provenance, RULES_VERSION, &window(), &mut Vec::new()).unwrap());
    inputs[1].original.source_scope_id = "d".repeat(64);
    assert!(SectionIdentity::from_inputs(Unpartitioned, &inputs, &[]).is_err());
    inputs[1].original.source_scope_id = inputs[0].original.source_scope_id.clone();
    inputs[1].interval.from = "2026-03-01T04:30:00.000000001Z".into();
    assert!(SectionIdentity::from_inputs(Unpartitioned, &inputs, &[]).is_err());
}
