use super::*;
use culprit_model::cleanup_report::CleanupExplanation;

#[test]
fn validate_source_outcomes_rejects_duplicates_and_oversized_lists() {
    let ok = SourceOutcome { source: SourceId::parse("cleanup").unwrap(), state: SourceState::Empty, reason: None };
    assert!(validate_source_outcomes(std::slice::from_ref(&ok)).is_ok());
    assert!(validate_source_outcomes(&[ok.clone(), ok]).is_err());
    let too_many: Vec<SourceOutcome> = (0..=MAX_CLEANUP_SOURCE_OUTCOMES)
        .map(|i| SourceOutcome {
            source: SourceId::parse(&format!("s{i}")).unwrap(),
            state: SourceState::Empty,
            reason: None,
        })
        .collect();
    assert!(validate_source_outcomes(&too_many).is_err());
}

#[test]
fn build_report_orders_limitations_for_empty_and_partial_sources() {
    let sources =
        vec![SourceOutcome { source: SourceId::parse("cleanup").unwrap(), state: SourceState::Partial, reason: None }];
    let retained = RetentionDetails { coverage_unknown: true, order_unknown: true, ..Default::default() };
    let expected = limitations(&sources, true, &retained, true);
    assert_eq!(expected.len(), 9);
    let report = build_report(sources, CleanupParts { retained, ..CleanupParts::default() }, true).unwrap();
    assert!(report.entries.is_empty());
    assert_eq!(report.limitations.len(), 7);
    assert_eq!(
        report.limitations,
        expected
            .into_iter()
            .enumerate()
            .filter_map(|(i, value)| (!matches!(i, 2 | 3)).then_some(value))
            .collect::<Vec<_>>()
    );
}

fn outcome(source: &str, state: SourceState) -> SourceOutcome {
    SourceOutcome { source: SourceId::parse(source).unwrap(), state, reason: None }
}

fn row<'a>(source: &'a str, key: &'a str, empty_horizon: bool) -> NativeRow<'a> {
    NativeRow { source, key, empty_horizon }
}

/// A read that found nothing may still say that its horizon is empty.
#[test]
fn an_empty_read_only_carries_empty_horizons() {
    let empty = outcome("cleanup", SourceState::Empty);
    let collected = outcome("cleanup", SourceState::Collected);
    assert!(consistent_native_source(Some(&empty), &[row("cleanup", "a", true)]));
    assert!(!consistent_native_source(Some(&empty), &[row("cleanup", "a", false)]));
    assert!(!consistent_native_source(Some(&empty), &[row("other", "a", true)]));
    assert!(!consistent_native_source(Some(&empty), &[row("cleanup", "a", true), row("cleanup", "b", false)]));
    assert!(consistent_native_source(Some(&collected), &[row("cleanup", "a", false)]));
    assert!(!consistent_native_source(Some(&collected), &[]));
}

/// A source and its row key name one original. Two reads may use the same key.
#[test]
fn an_original_is_listed_once() {
    let listed = |originals: &[(&str, &str)]| {
        let said = || ReportText::display_only("Said.");
        let entry = |(source, key): &(&str, &str)| CleanupExplanation {
            reference: CleanupReference { source: (*source).into(), observation_key: (*key).into(), identity: None },
            mechanisms: Vec::new(),
            title: said(),
            explanation: said(),
            metrics: Vec::new(),
            investigation: said(),
            verify: said(),
        };
        let points = originals.iter().map(entry).collect();
        let report = build_report(Vec::new(), CleanupParts { points, ..CleanupParts::default() }, false).ok()?;
        let named = |entry: CleanupExplanation| (entry.reference.source, entry.reference.observation_key);
        Some(report.entries.into_iter().map(named).collect::<Vec<_>>())
    };
    let order = |originals: &[(&str, &str)]| {
        Some(originals.iter().map(|(source, key)| (source.to_string(), key.to_string())).collect::<Vec<_>>())
    };
    assert_eq!(listed(&[("b", "2"), ("a", "2"), ("a", "1")]), order(&[("a", "1"), ("a", "2"), ("b", "2")]));
    assert_eq!(listed(&[("b", "1"), ("a", "1")]), order(&[("a", "1"), ("b", "1")]));
    assert_eq!(listed(&[("a", "1"), ("b", "1"), ("a", "1")]), None);
}

#[test]
fn a_read_is_rejected_for_its_own_rows_only() {
    let sources = [outcome("first", SourceState::Collected), outcome("second", SourceState::Collected)];
    let rows = || [row("first", "a", false), row("second", "a", false), row("second", "a", false)];
    let read = assess_reads(&sources, ["first", "second"], rows());
    assert_eq!((read.rejected, read.unknown_source), (BTreeSet::from(["second".to_owned()]), false));
    let read = assess_reads(&sources[..1], ["first", "second"], [row("first", "a", false)]);
    assert!(read.unknown_source, "nobody said how the second read went");
    assert!(assess_reads(&[], ["first"], []).unknown_source);
}

/// The source that was refused changes, and no other. One that already failed keeps its own reason.
#[test]
fn a_refused_source_is_marked() {
    let states = |name: &str, has_rows| {
        let mut sources = vec![outcome("first", SourceState::Collected), outcome("failed", SourceState::Partial)];
        withhold_invalid_source(&mut sources, name, has_rows);
        sources.iter().map(|outcome| (outcome.state, outcome.reason.is_some())).collect::<Vec<_>>()
    };
    let failed = (SourceState::Partial, false);
    assert_eq!(states("first", true), [(SourceState::Partial, true), failed]);
    assert_eq!(states("first", false), [(SourceState::Unavailable, true), failed]);
    assert_eq!(states("failed", true), [(SourceState::Collected, false), failed]);
    assert_eq!(states("new", false)[2], (SourceState::Unavailable, true));
}

#[test]
fn a_refused_source_is_noted_once() {
    let note = |collector: &str, message| CollectorNote {
        collector: collector.into(),
        message: culprit_model::LocalizedText::new(message),
        table: None,
    };
    let count = |mut notes: Vec<CollectorNote>| {
        let refused = BTreeSet::from(["first".to_owned()]);
        let report = finish_scan(build_report(Vec::new(), CleanupParts::default(), false), &mut notes, refused);
        assert!(report.unwrap().limitations.contains(&message!("view.cleanup.invalid").into()));
        notes.len()
    };
    let invalid = || message!("view.cleanup.invalid");
    assert_eq!(count(vec![]), 1);
    assert_eq!(count(vec![note("first", invalid())]), 1);
    assert_eq!(count(vec![note("second", invalid())]), 2);
    assert_eq!(count(vec![note("first", message!("view.cleanup.limit.point"))]), 2);
    let mut notes = Vec::new();
    assert!(finish_scan(Err(invalid_cleanup()), &mut notes, BTreeSet::new()).is_none());
    assert_eq!(notes[0].collector, "cleanup");
}

/// A made-up engine whose reads each bring one row: a holder, or that nothing is held.
#[derive(Clone, Debug, PartialEq)]
enum Own {
    Holder,
    Nothing,
    Other,
}

impl OwnCleanup for Own {
    fn cleanup_finding(&self, source: &str) -> Option<CleanupFinding> {
        match self {
            Self::Holder => Some(CleanupFinding::Holder),
            Self::Nothing if source == "holders" => Some(CleanupFinding::NothingHeld),
            Self::Nothing | Self::Other => None,
        }
    }

    fn explains_an_incident(&self) -> bool {
        false
    }

    fn explain_cleanup(rows: Vec<CleanupRow<'_, Self>>, _: &[SourceOutcome]) -> Result<CleanupParts> {
        let points = rows.into_iter().map(|row| point(row.reference)).collect();
        Ok(CleanupParts { points, ..CleanupParts::default() })
    }
}

fn point(reference: CleanupReference) -> CleanupExplanation {
    let said = || ReportText::from(message!("view.cleanup.limit.point"));
    CleanupExplanation {
        reference,
        mechanisms: Vec::new(),
        title: said(),
        explanation: said(),
        metrics: Vec::new(),
        investigation: said(),
        verify: said(),
    }
}

fn read(source: &str, state: SourceState) -> SourceOutcome {
    SourceOutcome { source: SourceId::parse(source).unwrap(), state, reason: None }
}

fn sample(source: &'static str, key: &'static str, own: Own) -> CleanupSample<'static, Own> {
    CleanupSample { source: source.into(), key: key.into(), own: std::borrow::Cow::Owned(own), is_valid: true }
}

fn scanned(
    sources: Vec<SourceOutcome>,
    refused: &[&str],
    rows: Vec<CleanupSample<'static, Own>>,
) -> (Result<CleanupReport>, BTreeSet<String>) {
    let refused = refused.iter().map(|source| (*source).to_owned()).collect();
    let found = FoundCleanup::Rows { reads: vec!["holders", "store"], refused, rows };
    explain_scan(ScannedCleanup { sources, found })
}

fn entries(report: &CleanupReport) -> Vec<(&str, &str)> {
    report
        .entries
        .iter()
        .map(|entry| (entry.reference.source.as_str(), entry.reference.observation_key.as_str()))
        .collect()
}

#[test]
fn a_source_that_contradicts_its_rows_costs_only_these_rows() {
    let sources = vec![read("holders", SourceState::Collected), read("store", SourceState::Unavailable)];
    let rows = vec![sample("holders", "one", Own::Holder), sample("store", "two", Own::Holder)];
    let (report, refused) = scanned(sources, &[], rows);
    let report = report.unwrap();
    assert_eq!(entries(&report), [("holders", "one")]);
    assert_eq!(refused, BTreeSet::from(["store".to_owned()]));
    let mut notes = Vec::new();
    let finished = finish_scan(Ok(report), &mut notes, refused).unwrap();
    assert_eq!(finished.limitations.last().unwrap().as_str(), t!("view.cleanup.invalid"));
    assert_eq!(notes.iter().map(|note| note.collector.as_str()).collect::<Vec<_>>(), ["store"]);
}

#[test]
fn two_rows_with_one_key_are_both_left_out_and_their_source_says_so() {
    let sources = vec![read("holders", SourceState::Collected), read("store", SourceState::Collected)];
    let twice = || sample("holders", "one", Own::Holder);
    let (report, refused) = scanned(sources, &[], vec![twice(), twice(), sample("store", "two", Own::Holder)]);
    let report = report.unwrap();
    assert_eq!(entries(&report), [("store", "two")]);
    assert_eq!(report.sources[0].state, SourceState::Unavailable);
    assert_eq!(refused, BTreeSet::from(["holders".to_owned()]));
}

/// The engine found one damaged row, but kept the others of the same read.
#[test]
fn a_source_that_its_engine_refused_in_part_keeps_its_other_rows() {
    let sources = vec![read("holders", SourceState::Collected), read("store", SourceState::Collected)];
    let rows = vec![sample("holders", "one", Own::Holder), sample("store", "two", Own::Holder)];
    let (report, refused) = scanned(sources, &["holders"], rows);
    let report = report.unwrap();
    assert_eq!(entries(&report), [("holders", "one"), ("store", "two")]);
    assert_eq!(report.sources[0].state, SourceState::Partial);
    assert_eq!(refused, BTreeSet::from(["holders".to_owned()]));
}

#[test]
fn a_row_that_does_not_hold_up_or_says_nothing_about_cleanup_refuses_the_report() {
    let sources = || vec![read("holders", SourceState::Collected), read("store", SourceState::Collected)];
    let damaged = CleanupSample { is_valid: false, ..sample("holders", "one", Own::Holder) };
    for row in [damaged, sample("holders", "one", Own::Other)] {
        let (report, refused) = scanned(sources(), &[], vec![row, sample("store", "two", Own::Holder)]);
        assert!(report.is_err() && refused.is_empty());
        let mut notes = Vec::new();
        assert!(finish_scan(report, &mut notes, refused).is_none());
        assert_eq!(notes[0].collector, "cleanup", "the scan says that the report is missing");
    }
}

#[test]
fn only_a_row_that_says_nothing_is_held_may_come_from_a_source_that_calls_itself_empty() {
    let empty = |rows| scanned(vec![read("holders", SourceState::Empty)], &["store"], rows).1.contains("holders");
    assert!(!empty(vec![sample("holders", "one", Own::Nothing)]));
    assert!(empty(vec![sample("holders", "one", Own::Holder)]));
    let another = [NativeRow { source: "store", key: "one", empty_horizon: true }];
    assert!(!consistent_native_source(Some(&read("holders", SourceState::Empty)), &another), "of another source");
}

#[test]
fn a_read_that_its_engine_checked_as_a_whole_gets_no_limitation_beside_its_own() {
    let whole = |parts| {
        let sources = vec![read("holders", SourceState::Collected)];
        explain_scan::<Own>(ScannedCleanup { sources, found: FoundCleanup::Whole(parts) })
    };
    let reference = CleanupReference { source: "holders".into(), observation_key: "one".into(), identity: None };
    let (report, refused) = whole(Ok(CleanupParts { points: vec![point(reference)], ..CleanupParts::default() }));
    let report = report.unwrap();
    assert_eq!(entries(&report), [("holders", "one")]);
    assert!(refused.is_empty());
    let mut notes = Vec::new();
    let said = report.limitations.clone();
    assert_eq!(finish_scan(Ok(report), &mut notes, refused).unwrap().limitations, said);
    assert!(notes.is_empty());
    assert!(whole(Err(invalid_cleanup())).0.is_err());
}
