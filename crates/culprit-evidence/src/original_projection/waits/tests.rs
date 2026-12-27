use super::{
    CountedWaits, OriginalProjection, QueryWaitSemantics, RecordedWaits, TelemetryStream, UnreadWork,
    WaitCaptureCoverage, WaitCaptureState, WaitClass, WaitDisposition, WaitMeasurement, WaitProjection, WorkMeasure,
};
use crate::original_projection::tests::{captured, fixture};
use culprit_model::{
    NativeIdentity,
    runtime_measurement::{
        MeasurementValue, NativeDefinitionReference, NativeMeasurementKey, RuntimeMetricUnit, StatementReferences,
    },
};
use culprit_protocol::wait_semantics::NativeWaitMeaning;

fn semantics(capture: WaitCaptureState) -> QueryWaitSemantics {
    let meaning = |disposition| NativeWaitMeaning { native_name: "native".into(), disposition };
    QueryWaitSemantics {
        capture,
        // A source needn't claim that it captured the waits all the time.
        coverage: WaitCaptureCoverage::Unverified,
        categories: [
            ("lock".into(), meaning(WaitDisposition::Analyze(WaitClass::Lock))),
            ("data".into(), meaning(WaitDisposition::Analyze(WaitClass::Io))),
            ("other data".into(), meaning(WaitDisposition::Analyze(WaitClass::Io))),
            ("idle".into(), meaning(WaitDisposition::Ignore)),
            ("unclear".into(), meaning(WaitDisposition::Unknown)),
        ]
        .into(),
    }
}

fn wait(category: &str, ms: u64) -> WaitMeasurement {
    WaitMeasurement {
        key: NativeMeasurementKey {
            native: NativeIdentity::new("wait"),
            references: StatementReferences {
                query: Some(NativeDefinitionReference {
                    native: NativeIdentity::new("query"),
                    definition_id: Some("a".repeat(64)),
                }),
                plan: None,
            },
            cohort: None,
        },
        category: category.into(),
        unit: RuntimeMetricUnit::Milliseconds,
        total: Some(MeasurementValue::count(ms)),
        average: None,
        minimum: None,
        maximum: None,
        last: None,
        standard_deviation: None,
        category_description: None,
        outcome_description: None,
    }
}

fn counted(capture: WaitCaptureState, all_read: bool, rows: &[WaitMeasurement]) -> Option<CountedWaits> {
    let semantics = semantics(capture);
    WaitProjection { semantics: Some(&semantics), all_read, complete: false }.recorded(rows)
}

/// Of rows that all have their number.
fn recorded(capture: WaitCaptureState, all_read: bool, rows: &[WaitMeasurement]) -> Option<RecordedWaits> {
    let counted = counted(capture, all_read, rows)?;
    assert_eq!(counted.unread, []);
    Some(counted.recorded)
}

#[test]
fn the_recorded_waits_of_all_statements_add_up_by_kind() {
    let rows = [wait("lock", 4849), wait("lock", 106), wait("data", 3), wait("other data", 4), wait("idle", 900)];
    let known =
        Some(RecordedWaits { known_ms: [(WaitClass::Lock, 4955.0), (WaitClass::Io, 7.0)].into(), unassigned_ms: 0.0 });
    assert_eq!(recorded(WaitCaptureState::Enabled, true, &rows), known);
    // Waits that were recorded before the capture was turned off still count.
    assert_eq!(recorded(WaitCaptureState::Disabled, true, &rows), known);
    assert_eq!(recorded(WaitCaptureState::Enabled, true, &[]), Some(RecordedWaits::default()));
}

#[test]
fn a_wait_that_the_source_cannot_name_leaves_the_kinds_that_it_can() {
    let rows = [wait("lock", 5), wait("unclear", 2), wait("unclear", 1)];
    let expected = RecordedWaits { known_ms: [(WaitClass::Lock, 5.0)].into(), unassigned_ms: 3.0 };
    assert_eq!(recorded(WaitCaptureState::Enabled, true, &rows), Some(expected));
}

#[test]
fn a_wait_that_is_missing_or_cannot_be_counted_leaves_the_whole_unknown() {
    let rows = [wait("lock", 5), wait("data", 1)];
    assert_eq!(recorded(WaitCaptureState::Enabled, false, &rows), None);
    assert_eq!(recorded(WaitCaptureState::Unavailable, true, &rows), None);
    assert_eq!(WaitProjection { semantics: None, all_read: true, complete: false }.recorded(&rows), None);
    let with = |row| recorded(WaitCaptureState::Enabled, true, &[rows[0].clone(), row]);
    assert_eq!(with(wait("unclear", u64::MAX)), None);
    assert_eq!(with(wait("not in the dictionary", 1)), None);
    assert_eq!(with(wait("lock", u64::MAX)), None);
    let mut unresolved = wait("lock", 1);
    unresolved.key.references.query = None;
    assert_eq!(with(unresolved.clone()), None);
    assert_eq!(with(WaitMeasurement { total: None, ..unresolved }), None);
    // Nobody knows of which kind it is, so nobody knows which kind to withhold.
    assert_eq!(with(WaitMeasurement { total: None, ..wait("unclear", 1) }), None);
}

#[test]
fn a_wait_without_its_number_withholds_only_its_own_kind() {
    let without = |category| WaitMeasurement { total: None, ..wait(category, 1) };
    let of = |rows: &[WaitMeasurement]| counted(WaitCaptureState::Enabled, true, rows).unwrap();
    let unread = |class, rows, known| UnreadWork { measure: WorkMeasure::Wait { class }, rows, known };
    let some = of(&[wait("lock", 5), wait("data", 3), without("data"), wait("other data", 4), without("idle")]);
    assert_eq!(some.unread, [unread(WaitClass::Io, 1, 7.0)]);
    assert_eq!(some.recorded.known_ms, [(WaitClass::Lock, 5.0), (WaitClass::Io, 7.0)].into());
    let none = of(&[wait("lock", 5), without("data"), without("data")]);
    assert_eq!(none.unread, [unread(WaitClass::Io, 2, 0.0)], "it isn't a kind of wait without any");
}

#[test]
fn the_waits_of_a_statement_are_complete_only_if_nothing_is_missing() {
    let fixture = fixture(1);
    let complete = |coverage, stream, joins_complete| {
        let semantics = QueryWaitSemantics { coverage, ..semantics(WaitCaptureState::Enabled) };
        let capture = OriginalProjection { streams: vec![(stream, 0)], rows: vec![], ..captured(&fixture, 0) };
        WaitProjection::new(&capture, Some(&semantics), joins_complete, &mut Vec::new()).complete
    };
    let (all_the_time, waits) = (WaitCaptureCoverage::Qualified, TelemetryStream::QueryWaits);
    assert!(complete(all_the_time, waits, true));
    assert!(!complete(WaitCaptureCoverage::Unverified, waits, true), "waits may have gone unrecorded");
    assert!(!complete(all_the_time, TelemetryStream::ResourceSamples, true), "nobody read the waits");
    assert!(!complete(all_the_time, waits, false), "a wait belongs to no statement");
}
