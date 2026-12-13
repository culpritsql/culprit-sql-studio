//! Publish query-history fragments selected from qualified originals.

use super::reference;
use culprit_core::{
    ResolvedReport, SectionSet, query_runtime_report::QueryRuntimeFragmentReport,
    query_wait_report::QueryWaitFragmentReport, telemetry::CapturedReadRef,
};
use culprit_model::{error::Result, error_detail::DeliveryProblem, message};
use serde_json::{Value, json};

const DISPLAY_ROWS: usize = 5;

pub enum Fragment<'a> {
    Runtime(&'a QueryRuntimeFragmentReport),
    Waits(&'a QueryWaitFragmentReport),
}

fn fragments<'a>(
    runtime: Option<&'a QueryRuntimeFragmentReport>,
    waits: Option<&'a QueryWaitFragmentReport>,
) -> impl Iterator<Item = Fragment<'a>> {
    [runtime.map(Fragment::Runtime), waits.map(Fragment::Waits)].into_iter().flatten()
}

/// A fresh, prepared scan already carries explanations produced by the owner from the qualified originals.
pub fn prepared(report: &SectionSet) -> impl Iterator<Item = Fragment<'_>> {
    fragments(report.runtime_fragments(), report.query_wait_fragments())
}

pub struct RetainedHistory {
    runtime: Option<QueryRuntimeFragmentReport>,
    waits: Option<QueryWaitFragmentReport>,
}

impl RetainedHistory {
    /// A saved report's cached wording does not qualify its measurements or its original references.
    pub fn from_report(report: &ResolvedReport<'_>) -> Self {
        let wire = report.wire();
        let original = report.snapshot().wire();
        Self {
            runtime: selected(
                crate::query_runtime_fragments::explain_snapshot(original),
                wire.sections.runtime_fragments().is_some(),
                || {
                    culprit_mssql::query_store::runtime_fragments::unavailable(&message!(
                        "view.runtime_fragments.invalid"
                    ))
                },
            ),
            waits: selected(
                crate::query_wait_fragments::explain_snapshot(original),
                wire.sections.query_wait_fragments().is_some(),
                || {
                    culprit_mssql::query_store::wait_fragments::unavailable(&message!(
                        "view.query_wait_fragments.invalid"
                    ))
                },
            ),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = Fragment<'_>> {
        fragments(self.runtime.as_ref(), self.waits.as_ref())
    }

    pub fn write_json(&self, output: &mut Value) -> Result<()> {
        let selected =
            self.iter().map(|fragment| Ok((fragment.key(), fragment.public_json()?))).collect::<Result<Vec<_>>>()?;
        for (key, value) in selected {
            output[key] = value;
        }
        Ok(())
    }
}

fn selected<T>(original: Result<Option<T>>, previously_present: bool, unavailable: impl FnOnce() -> T) -> Option<T> {
    match original {
        Ok(Some(report)) => Some(report),
        Ok(None) if !previously_present => None,
        Ok(None) | Err(_) => Some(unavailable()),
    }
}

pub struct FragmentClocks<'a> {
    pub window: Option<(&'a str, &'a str)>,
    pub collected_from: Option<&'a str>,
    pub collected_until: Option<&'a str>,
}

impl<'a> Fragment<'a> {
    fn key(&self) -> &'static str {
        match self {
            Self::Runtime(_) => "runtime_fragments",
            Self::Waits(_) => "query_wait_fragments",
        }
    }

    pub fn clocks(&self) -> FragmentClocks<'a> {
        let (description, collected_from, collected_until) = match *self {
            Self::Runtime(report) => (&report.description, &report.collected_from, &report.collected_until),
            Self::Waits(report) => (&report.description, &report.collected_from, &report.collected_until),
        };
        let window = description
            .as_deref()
            .and_then(|description| description.query_history())
            .map(|history| (history.interval.from.as_str(), history.interval.until.as_str()));
        FragmentClocks {
            window,
            collected_from: collected_from.as_deref(),
            collected_until: collected_until.as_deref(),
        }
    }

    /// Keep exact values and both original clocks. Acquisition and row identities remain opaque.
    pub fn public_json(&self) -> Result<Value> {
        let clocks = self.clocks();
        let window = clocks.window.map(|(from, until)| json!({"from": from, "until": until}));
        match self {
            Self::Runtime(report) => {
                let entries = entries(&report.entries, report.read.as_deref(), |read, entry| {
                    let reference = reference(("runtime-fragment-v1", read, &entry.reference))?;
                    Ok(json!({
                        "reference": reference, "informational": entry.reference.is_informational(),
                        "executions": entry.executions, "first_execution_at": entry.first_execution_at,
                        "last_execution_at": entry.last_execution_at, "metrics": entry.metrics,
                        "page_server_reads": entry.page_server_reads, "page_server_explanation": entry.page_server_explanation,
                    }))
                })?;
                Ok(json!({
                    "title": report.title, "summary": report.summary, "source_state": report.source_state,
                    "source_reason": report.source_reason, "read_complete": report.read_complete,
                    "references_complete": report.references_complete, "selected_rows": report.selected_rows,
                    "observed_rows": report.observed_rows, "entries_presented": entries.len(),
                    "entries_limited": report.presentation_limited || report.entries.len() > entries.len(),
                    "entries": entries, "limitations": report.limitations, "history_window": window,
                    "collected_from": clocks.collected_from, "collected_until": clocks.collected_until,
                    "historical_context": true,
                }))
            }
            Self::Waits(report) => {
                let entries = entries(&report.entries, report.read.as_deref(), |read, entry| {
                    let reference = reference(("query-wait-fragment-v1", read, &entry.reference))?;
                    Ok(json!({
                        "reference": reference, "informational": entry.reference.is_informational(),
                        "category": entry.category, "category_description": entry.category_description,
                        "outcome_description": entry.outcome_description, "unit": entry.unit, "metrics": entry.metrics,
                    }))
                })?;
                Ok(json!({
                    "title": report.title, "summary": report.summary, "source_state": report.source_state,
                    "source_reason": report.source_reason, "selected_rows": report.selected_rows, "observed_rows": report.observed_rows,
                    "capture": report.capture, "interval_coverage": report.interval_coverage,
                    "references_complete": report.references_complete, "read_complete": report.read_complete,
                    "entries_available": report.observed_rows, "entries_presented": entries.len(),
                    "entries_limited": report.presentation_limited || report.entries.len() > entries.len(),
                    "entries": entries, "limitations": report.limitations, "history_window": window,
                    "collected_from": clocks.collected_from, "collected_until": clocks.collected_until,
                    "historical_context": true,
                }))
            }
        }
    }
}

fn entries<T>(
    rows: &[T],
    read: Option<&CapturedReadRef>,
    value: impl Fn(&CapturedReadRef, &T) -> Result<Value>,
) -> Result<Vec<Value>> {
    rows.iter()
        .take(DISPLAY_ROWS)
        .map(|row| value(read.ok_or_else(|| DeliveryProblem::Integrity.error())?, row))
        .collect()
}

#[cfg(test)]
mod tests {
    use culprit_model::error_detail::DeliveryProblem;

    use super::*;

    #[test]
    fn missing_invalid_and_empty_fragments_have_distinct_publication_outcomes() {
        assert_eq!(selected(Ok(None), false, || 1), None);
        assert_eq!(selected(Ok(None), true, || 1), Some(1));
        assert_eq!(selected(Err(DeliveryProblem::Integrity.error()), false, || 1), Some(1));
        assert_eq!(selected(Ok(Some(0)), true, || 1), Some(0));
        let error = reference(std::collections::BTreeMap::from([((1, 2), 0)])).unwrap_err();
        assert_eq!(json!(error), json!(DeliveryProblem::Integrity.error()));
        assert!(entries::<()>(&[], None, |_, _| unreachable!()).unwrap().is_empty());
        let error = entries(&[()], None, |_, _| unreachable!()).unwrap_err();
        assert_eq!(json!(error), json!(DeliveryProblem::Integrity.error()));
    }
}
