//! Publish query-history fragments selected from qualified originals.

use super::reference;
use culprit_core::{query_runtime_report::QueryRuntimeFragmentReport, query_wait_report::QueryWaitFragmentReport};
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_protocol::captured_snapshot::CapturedReadRef;
use serde_json::{Value, json};

const DISPLAY_ROWS: usize = 5;

pub enum Fragment<'a> {
    Runtime(&'a QueryRuntimeFragmentReport),
    Waits(&'a QueryWaitFragmentReport),
}

pub struct FragmentClocks<'a> {
    pub window: Option<(&'a str, &'a str)>,
    pub collected_from: Option<&'a str>,
    pub collected_until: Option<&'a str>,
}

impl<'a> Fragment<'a> {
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
    fn entries_need_their_read_and_an_empty_list_does_not() {
        let error = reference(std::collections::BTreeMap::from([((1, 2), 0)])).unwrap_err();
        assert_eq!(json!(error), json!(DeliveryProblem::Integrity.error()));
        assert!(entries::<()>(&[], None, |_, _| unreachable!()).unwrap().is_empty());
        let error = entries(&[()], None, |_, _| unreachable!()).unwrap_err();
        assert_eq!(json!(error), json!(DeliveryProblem::Integrity.error()));
    }
}
