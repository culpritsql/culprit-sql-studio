//! Portable cleanup report assembly: source outcome validation, entry ordering, limitations, and summary.

use culprit_check_kit::maintenance::RetentionDetails;
use culprit_model::{i18n::ReportText, message};
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    CollectorNote, Error, Result, SourceId, SourceOutcome, SourceState,
    cleanup_report::{CleanupExplanation, CleanupReport},
    format, locate_error, t,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.cleanup.title"));

pub const MAX_CLEANUP_SOURCE_OUTCOMES: usize = 128;

/// One admitted original, including the native distinction between an empty horizon and no sample.
pub struct NativeRow<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub empty_horizon: bool,
}

pub struct NativeCoverage {
    pub rejected: BTreeSet<String>,
    pub unknown_source: bool,
}

pub fn consistent_native_source(source: Option<&SourceOutcome>, rows: &[NativeRow<'_>]) -> bool {
    if source.is_some_and(|source| {
        source.state == SourceState::Empty
            && rows.iter().all(|row| row.source == source.source.as_str() && row.empty_horizon)
    }) {
        return true;
    }
    culprit_model::coverage::consistent_source(source, rows.iter().map(|row| row.source))
}

/// Validate source-local identities and original zero-row receipts in one pass over the selected reads.
pub fn assess_reads<'a>(
    sources: &[SourceOutcome],
    declared: impl IntoIterator<Item = &'a str>,
    rows: impl IntoIterator<Item = NativeRow<'a>>,
) -> NativeCoverage {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for name in declared {
        groups.entry(name).or_default();
    }
    let mut keys = BTreeSet::new();
    let mut rejected = BTreeSet::new();
    let mut unknown_source = sources.is_empty();
    for row in rows {
        if !keys.insert((row.source, row.key)) {
            rejected.insert(row.source.to_owned());
        }
        groups.entry(row.source).or_default().push(row);
    }
    for (name, rows) in groups {
        let outcome = sources.iter().find(|source| source.source == name);
        unknown_source |= outcome.is_none();
        if !consistent_native_source(outcome, &rows) {
            rejected.insert(name.to_owned());
        }
    }
    NativeCoverage { rejected, unknown_source }
}

/// Merge extra retention source coverage rows into the caller's selected source outcomes without duplicating source IDs.
pub fn merge_source_outcomes(
    sources: &[SourceOutcome],
    retention_sources: impl IntoIterator<Item = (impl AsRef<str>, SourceState)>,
) -> Vec<SourceOutcome> {
    let mut selected = sources.to_vec();
    for (source, state) in retention_sources {
        let name = source.as_ref();
        if !selected.iter().any(|outcome| outcome.source == name)
            && let Ok(id) = SourceId::parse(name)
        {
            selected.push(SourceOutcome { source: id, state, reason: None });
        }
    }
    selected
}

/// Validate cleanup source outcome bounds, control characters, and uniqueness.
pub fn validate_source_outcomes(sources: &[SourceOutcome]) -> Result<()> {
    if sources.len() > MAX_CLEANUP_SOURCE_OUTCOMES {
        return Err(locate_error!(invalid()));
    }
    let mut outcomes = BTreeSet::new();
    for source in sources {
        if source.source.is_empty()
            || source.source.len() > 512
            || source.source.chars().any(char::is_control)
            || !outcomes.insert(source.source.as_str())
        {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(())
}

pub fn withhold_invalid_source(sources: &mut Vec<SourceOutcome>, name: &str, has_rows: bool) {
    let invalid = message!("view.cleanup.invalid");
    let state = if has_rows { SourceState::Partial } else { SourceState::Unavailable };
    if let Some(source) = sources.iter_mut().find(|source| source.source == name) {
        if matches!(source.state, SourceState::Collected | SourceState::Empty) {
            source.state = state;
            source.reason = Some(invalid.into());
        }
    } else if let Ok(source) = culprit_model::SourceId::parse(name) {
        sources.push(SourceOutcome { source, state, reason: Some(culprit_model::LocalizedText::new(invalid)) });
    }
}

pub fn finish_scan(
    explained: Result<CleanupReport>,
    notes: &mut Vec<CollectorNote>,
    mut invalid_sources: BTreeSet<String>,
) -> Option<CleanupReport> {
    let mut report = match explained {
        Ok(report) => Some(report),
        Err(_) => {
            invalid_sources.insert("cleanup".into());
            None
        }
    };
    if !invalid_sources.is_empty()
        && let Some(report) = &mut report
    {
        report.limitations.push(message!("view.cleanup.invalid").into());
    }
    let message = message!("view.cleanup.invalid");
    for source in invalid_sources {
        if !notes.iter().any(|note| note.collector == source && note.message.source() == Some(&message)) {
            notes.push(CollectorNote {
                collector: source,
                message: culprit_model::LocalizedText::new(message.clone()),
                table: None,
            });
        }
    }
    report
}

/// Combine each original once. A repeated source and row key across families cannot identify two entries.
pub fn build_report(
    sources: Vec<SourceOutcome>,
    points: Vec<CleanupExplanation>,
    retained: RetentionDetails,
    unknown_source: bool,
) -> Result<CleanupReport> {
    let has_points = !points.is_empty();
    let limitations = limitations(&sources, has_points, &retained, unknown_source);
    let mut entries = retained.entries;
    entries.extend(points);
    entries.sort_by(|left, right| {
        (&left.reference.source, &left.reference.observation_key)
            .cmp(&(&right.reference.source, &right.reference.observation_key))
    });
    if entries.windows(2).any(|pair| {
        let (a, b) = (&pair[0].reference, &pair[1].reference);
        a.source == b.source && a.observation_key == b.observation_key
    }) {
        return Err(locate_error!(invalid()));
    }
    let summary = if entries.is_empty() {
        t!("view.cleanup.summary.empty")
    } else {
        t!("view.cleanup.summary.entries", n = entries.len(), count = format::digits(entries.len().to_string()))
    };
    Ok(CleanupReport {
        sources,
        title: REPORT_TITLE.display(),
        summary,
        limitations,
        boundaries: retained.boundaries,
        entries,
    })
}

fn limitations(
    sources: &[SourceOutcome],
    has_points: bool,
    retained: &RetentionDetails,
    unknown_source: bool,
) -> Vec<ReportText> {
    let mut limitations = vec![
        ReportText::from(message!("view.cleanup.limit.point")),
        ReportText::from(message!("view.cleanup.limit.ownership")),
    ];
    if has_points {
        limitations.push(ReportText::from(message!("view.cleanup.limit.native_clocks")));
        limitations.push(ReportText::from(message!("view.cleanup.limit.independent_reads")));
    }
    if !retained.boundaries.is_empty() || retained.coverage_unknown {
        limitations.push(ReportText::from(message!("view.cleanup.limit.horizon_units")));
        if retained.coverage_unknown {
            limitations.push(ReportText::from(message!("view.cleanup.limit.coverage_unknown")));
        }
        if retained.order_unknown {
            limitations.push(ReportText::from(message!("view.cleanup.limit.order_unknown")));
        }
    }
    if unknown_source || retained.source_unknown {
        limitations.push(ReportText::from(message!("view.cleanup.limit.source_unknown")));
    }
    if sources.iter().any(|source| source.state == SourceState::Partial) {
        limitations.push(ReportText::from(message!("view.cleanup.limit.source_partial")));
    }
    if sources.iter().any(|source| matches!(source.state, SourceState::Unavailable | SourceState::NotApplicable)) {
        limitations.push(ReportText::from(message!("view.cleanup.limit.source_unavailable")));
    }
    limitations
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.cleanup.invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::cleanup_report::CleanupReference;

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
        let sources = vec![SourceOutcome {
            source: SourceId::parse("cleanup").unwrap(),
            state: SourceState::Partial,
            reason: None,
        }];
        let retained = RetentionDetails { coverage_unknown: true, order_unknown: true, ..Default::default() };
        let expected = limitations(&sources, true, &retained, true);
        assert_eq!(expected.len(), 9);
        let report = build_report(sources, Vec::new(), retained, true).unwrap();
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
                reference: CleanupReference {
                    source: (*source).into(),
                    observation_key: (*key).into(),
                    identity: None,
                },
                mechanisms: Vec::new(),
                title: said(),
                explanation: said(),
                metrics: Vec::new(),
                investigation: said(),
                verify: said(),
            };
            let points = originals.iter().map(entry).collect();
            let report = build_report(Vec::new(), points, RetentionDetails::default(), false).ok()?;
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

    #[test]
    fn a_source_is_merged_once() {
        let sources = [outcome("first", SourceState::Collected)];
        let merged = merge_source_outcomes(
            &sources,
            [("first", SourceState::Partial), ("second", SourceState::Empty), ("", SourceState::Empty)],
        );
        let states: Vec<_> = merged.iter().map(|outcome| (outcome.source.as_str(), outcome.state)).collect();
        assert_eq!(states, [("first", SourceState::Collected), ("second", SourceState::Empty)]);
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
            let report = finish_scan(
                build_report(Vec::new(), Vec::new(), RetentionDetails::default(), false),
                &mut notes,
                refused,
            );
            assert!(report.unwrap().limitations.contains(&message!("view.cleanup.invalid").into()));
            notes.len()
        };
        let invalid = || message!("view.cleanup.invalid");
        assert_eq!(count(vec![]), 1);
        assert_eq!(count(vec![note("first", invalid())]), 1);
        assert_eq!(count(vec![note("second", invalid())]), 2);
        assert_eq!(count(vec![note("first", message!("view.cleanup.limit.point"))]), 2);
        let mut notes = Vec::new();
        assert!(finish_scan(Err(invalid_report()), &mut notes, BTreeSet::new()).is_none());
        assert_eq!(notes[0].collector, "cleanup");
    }

    fn invalid_report() -> Error {
        super::invalid()
    }
}
