use super::{CdcReport, ChangeFeedReport};
use culprit_model::{
    SourceState, StateSourceCoverage,
    sections::change_capture::{ChangeCaptureEntry, PresentedChangeCaptureEntry},
};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Independent family explanations; each retained original supplies its own source/clock/coverage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ChangeCaptureReports {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cdc: Option<Vec<CdcReport>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub change_feed: Option<Vec<ChangeFeedReport>>,
}

/// Readable context for one original. Each caller supplies its own display budget.
pub struct ChangeCaptureHistory<'a> {
    pub title: &'a str,
    pub summary: &'a str,
    pub source_state: SourceState,
    pub sources: &'a [StateSourceCoverage],
    pub read_complete: bool,
    pub original_read_bounds: Option<ChangeCaptureBounds<'a>>,
    pub limitations: &'a [String],
    entries: &'a [ChangeCaptureEntry],
}

#[derive(Serialize)]
pub struct ChangeCaptureBounds<'a> {
    pub from: &'a str,
    pub until: &'a str,
}

impl<'a> From<&'a NativeReadContext> for ChangeCaptureBounds<'a> {
    fn from(context: &'a NativeReadContext) -> Self {
        Self { from: &context.observed_from, until: &context.observed_until }
    }
}

impl ChangeCaptureHistory<'_> {
    pub fn entries_available(&self) -> usize {
        self.entries.len()
    }

    pub fn entries(
        &self,
        entry_limit: usize,
        field_limit: usize,
    ) -> impl ExactSizeIterator<Item = PresentedChangeCaptureEntry<'_>> {
        self.entries.iter().take(entry_limit).map(move |entry| entry.presented(field_limit))
    }
}

impl<'a> From<&'a CdcReport> for ChangeCaptureHistory<'a> {
    fn from(report: &'a CdcReport) -> Self {
        Self {
            title: &report.title,
            summary: &report.summary,
            source_state: report.source_state,
            sources: &report.sources,
            read_complete: report.read_complete,
            original_read_bounds: report.context.as_ref().map(ChangeCaptureBounds::from),
            limitations: &report.limitations,
            entries: &report.entries,
        }
    }
}

impl<'a> From<&'a ChangeFeedReport> for ChangeCaptureHistory<'a> {
    fn from(report: &'a ChangeFeedReport) -> Self {
        Self {
            title: &report.title,
            summary: &report.summary,
            source_state: report.source_state,
            sources: &report.sources,
            read_complete: report.read_complete,
            original_read_bounds: report.context.as_ref().map(ChangeCaptureBounds::from),
            limitations: &report.limitations,
            entries: &report.entries,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ChangeCaptureReports;
    use crate::operations::{cdc, change_feed};
    use culprit_model::Roster;

    #[test]
    fn absent_child_and_explicit_empty_child_remain_distinct_without_a_combined_health_state() {
        let absent = ChangeCaptureReports::default();
        assert_eq!(serde_json::to_value(&absent).unwrap(), serde_json::json!({}));
        let empty_cdc = ChangeCaptureReports { cdc: Some(vec![]), change_feed: None };
        let json = serde_json::to_value(&empty_cdc).unwrap();
        assert_eq!(json, serde_json::json!({"cdc":[]}));
        let restored: ChangeCaptureReports = serde_json::from_value(json).unwrap();
        assert_eq!(restored.cdc.as_ref().unwrap().len(), 0);
        assert!(restored.change_feed.is_none());
    }

    #[test]
    fn withdrawn_native_reports_claim_the_owner_without_imputing_an_original() {
        let empty = Roster::new([], &[]).unwrap();
        let owner = Roster::new([&culprit_mssql_portable::PROFILE], &[]).unwrap();
        let reason = culprit_model::message!("view.change_capture.history.sharing_withheld");
        let report = ChangeCaptureReports {
            cdc: Some(vec![cdc::unavailable(&reason)]),
            change_feed: Some(vec![change_feed::unavailable(&reason)]),
        };
        assert!(empty.admit_value(&ChangeCaptureReports::default()).is_ok());
        assert!(empty.admit_value(&report).is_err());
        owner.admit_value(&report).unwrap();
        let cdc = &report.cdc.unwrap()[0];
        let feed = &report.change_feed.unwrap()[0];
        assert!(cdc.context.is_none() && feed.context.is_none());
        assert!(cdc.entries.is_empty() && feed.entries.is_empty());
    }
}
