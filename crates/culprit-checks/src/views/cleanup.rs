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
}
