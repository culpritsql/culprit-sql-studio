//! Portable cleanup report assembly: source outcome validation, entry ordering, limitations, and summary.

use culprit_model::{i18n::ReportText, message};
use std::collections::BTreeMap;

use culprit_model::{
    Error, Result, SourceId, SourceOutcome, SourceState,
    cleanup_report::{CleanupBoundary, CleanupExplanation, CleanupReport},
    format, locate_error, t,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.cleanup.title"));

pub const MAX_CLEANUP_SOURCE_OUTCOMES: usize = 128;

pub struct CleanupReportInput {
    pub sources: Vec<SourceOutcome>,
    pub entries: Vec<CleanupExplanation>,
    pub boundaries: Vec<CleanupBoundary>,
    pub has_points: bool,
    pub has_retention: bool,
    pub has_population: bool,
    pub metadata_complete: bool,
    pub any_horizon_order_unknown: bool,
    pub unknown_source: bool,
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
pub fn validate_source_outcomes(sources: &[SourceOutcome]) -> Result<BTreeMap<&str, &SourceOutcome>> {
    if sources.len() > MAX_CLEANUP_SOURCE_OUTCOMES {
        return Err(locate_error!(invalid()));
    }
    let mut outcomes = BTreeMap::new();
    for source in sources {
        if source.source.is_empty()
            || source.source.len() > 512
            || source.source.chars().any(char::is_control)
            || outcomes.insert(source.source.as_str(), source).is_some()
        {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(outcomes)
}

/// Sort entries, assemble portable cleanup limitations, and format the report summary.
pub fn build_report(mut input: CleanupReportInput) -> CleanupReport {
    input.entries.sort_by(|left, right| {
        (&left.reference.source, &left.reference.observation_key)
            .cmp(&(&right.reference.source, &right.reference.observation_key))
    });
    let mut limitations = vec![
        ReportText::from(message!("view.cleanup.limit.point")),
        ReportText::from(message!("view.cleanup.limit.ownership")),
    ];
    if input.has_points {
        limitations.push(ReportText::from(message!("view.cleanup.limit.native_clocks")));
        limitations.push(ReportText::from(message!("view.cleanup.limit.independent_reads")));
    }
    if input.has_retention {
        limitations.push(ReportText::from(message!("view.cleanup.limit.horizon_units")));
        if !input.has_population || !input.metadata_complete {
            limitations.push(ReportText::from(message!("view.cleanup.limit.coverage_unknown")));
        }
        if input.any_horizon_order_unknown {
            limitations.push(ReportText::from(message!("view.cleanup.limit.order_unknown")));
        }
    }
    if input.unknown_source {
        limitations.push(ReportText::from(message!("view.cleanup.limit.source_unknown")));
    }
    if input.sources.iter().any(|source| source.state == SourceState::Partial) {
        limitations.push(ReportText::from(message!("view.cleanup.limit.source_partial")));
    }
    if input.sources.iter().any(|source| matches!(source.state, SourceState::Unavailable | SourceState::NotApplicable))
    {
        limitations.push(ReportText::from(message!("view.cleanup.limit.source_unavailable")));
    }
    let summary = if input.entries.is_empty() {
        t!("view.cleanup.summary.empty")
    } else {
        t!(
            "view.cleanup.summary.entries",
            n = input.entries.len(),
            count = format::digits(input.entries.len().to_string())
        )
    };
    CleanupReport {
        sources: input.sources,
        title: REPORT_TITLE.display(),
        summary,
        limitations,
        boundaries: input.boundaries,
        entries: input.entries,
    }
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
        let report = build_report(CleanupReportInput {
            sources: vec![SourceOutcome {
                source: SourceId::parse("cleanup").unwrap(),
                state: SourceState::Partial,
                reason: None,
            }],
            entries: Vec::new(),
            boundaries: Vec::new(),
            has_points: true,
            has_retention: true,
            has_population: false,
            metadata_complete: false,
            any_horizon_order_unknown: true,
            unknown_source: true,
        });
        assert!(report.entries.is_empty());
        assert_eq!(report.limitations.len(), 9);
    }
}
