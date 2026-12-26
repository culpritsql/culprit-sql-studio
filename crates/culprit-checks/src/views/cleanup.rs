//! The report on what holds cleanup back: check the rows and how each read ended, and put what the engine says of them in
//! order, with its limitations.

use culprit_check_kit::{
    maintenance::RetentionDetails,
    own_cleanup::{
        CleanupFinding, CleanupParts, CleanupRow, CleanupSample, FoundCleanup, MAX_CLEANUP_ROWS, OwnCleanup,
        ScannedCleanup, invalid_cleanup,
    },
};
use culprit_model::{cleanup_report::CleanupReference, i18n::ReportText, message};
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    CollectorNote, Result, SourceId, SourceOutcome, SourceState, cleanup_report::CleanupReport, format, locate_error, t,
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

fn native_row<'a, Own: OwnCleanup + Clone>(row: &'a CleanupSample<'_, Own>) -> NativeRow<'a> {
    let finding = row.own.cleanup_finding(&row.source);
    NativeRow { source: &row.source, key: &row.key, empty_horizon: finding == Some(CleanupFinding::NothingHeld) }
}

/// The report on rows that are checked one by one. `sources` are exactly those of the report, including those that failed
/// without a row.
pub fn explain<Own: OwnCleanup + Clone>(
    rows: &[CleanupSample<'_, Own>],
    sources: &[SourceOutcome],
) -> Result<CleanupReport> {
    let invalid = || locate_error!(invalid_cleanup());
    if rows.len() > MAX_CLEANUP_ROWS || rows.iter().any(|row| !row.is_valid) {
        return Err(invalid());
    }
    validate_source_outcomes(sources)?;
    let coverage = assess_reads(sources, [], rows.iter().map(native_row));
    if !coverage.rejected.is_empty() {
        return Err(invalid());
    }
    let rows = rows.iter().map(|row| {
        row.own.cleanup_finding(&row.source)?;
        let reference =
            CleanupReference { source: row.source.to_string(), observation_key: row.key.to_string(), identity: None };
        Some(CleanupRow { reference, own: &*row.own })
    });
    let rows = rows.collect::<Option<_>>().ok_or_else(invalid)?;
    build_report(sources.to_vec(), Own::explain_cleanup(rows, sources)?, coverage.unknown_source)
}

/// The report on what its engine explained without single rows.
pub fn explain_parts(parts: CleanupParts, sources: &[SourceOutcome]) -> Result<CleanupReport> {
    validate_source_outcomes(sources)?;
    build_report(sources.to_vec(), parts, sources.is_empty())
}

/// The report on a scan, and the sources with something that was left out of it. A source that contradicts its rows costs
/// only these rows, not the others.
pub fn explain_scan<Own: OwnCleanup + Clone>(
    scanned: ScannedCleanup<'_, Own>,
) -> (Result<CleanupReport>, BTreeSet<String>) {
    let ScannedCleanup { mut sources, found } = scanned;
    let (reads, mut refused, mut rows) = match found {
        FoundCleanup::Whole(parts) => {
            return (parts.and_then(|parts| explain_parts(parts, &sources)), BTreeSet::new());
        }
        FoundCleanup::Rows { reads, refused, rows } => (reads, refused, rows),
    };
    let coverage = assess_reads(&sources, reads, rows.iter().map(native_row));
    rows.retain(|row| !coverage.rejected.contains(&*row.source));
    refused.extend(coverage.rejected);
    for source in &refused {
        let has_rows = rows.iter().any(|row| row.source == *source);
        withhold_invalid_source(&mut sources, source, has_rows);
    }
    (explain(&rows, &sources), refused)
}

/// Validate cleanup source outcome bounds, control characters, and uniqueness.
pub fn validate_source_outcomes(sources: &[SourceOutcome]) -> Result<()> {
    if sources.len() > MAX_CLEANUP_SOURCE_OUTCOMES {
        return Err(locate_error!(invalid_cleanup()));
    }
    let mut outcomes = BTreeSet::new();
    for source in sources {
        if source.source.is_empty()
            || source.source.len() > 512
            || source.source.chars().any(char::is_control)
            || !outcomes.insert(source.source.as_str())
        {
            return Err(locate_error!(invalid_cleanup()));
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
    CleanupParts { points, retained }: CleanupParts,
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
        return Err(locate_error!(invalid_cleanup()));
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

#[cfg(test)]
mod tests;
