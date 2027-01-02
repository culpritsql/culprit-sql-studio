//! What a running request says about the maintenance that it does: from which view it was read, and which request it is.

use crate::{
    CollectionStop, NativeReadContext, reports::maintenance_progress_report::MaintenanceProgressEntry,
    request_work::FocusedRequestRead,
};
use culprit_model::{NativeIdentity, Result, StateSourceCoverage};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What an engine says about the progress that it reports.
pub trait OwnProgress<Command, Wait> {
    const SOURCES: &'static ProgressSources;
    /// A report has one entry for each row. The limits of the reading are added once.
    fn progress_entry(&self, limitations: &mut Vec<String>) -> Result<MaintenanceProgressEntry<Command, Wait>>;
    /// The same for the request that a chain of waits was read for, if that read also looked at its maintenance.
    fn entry_beside_blocking(&self) -> Option<Result<MaintenanceProgressEntry<Command, Wait>>>;
}

/// One route may search several views. Only the view that returned a
/// point can supply a positive count. An empty search may name its route.
pub struct ProgressSources {
    pub route: &'static str,
    pub views: &'static [&'static str],
    pub empty: &'static str,
}

impl ProgressSources {
    pub fn recognizes(&self, source: &str) -> bool {
        source == self.route || self.views.contains(&source)
    }

    pub fn admits(&self, coverage: &StateSourceCoverage) -> bool {
        self.views.contains(&coverage.source.as_str()) || coverage.records == 0 && coverage.source == self.empty
    }

    pub fn matches_header(&self, route: &str, coverage: &StateSourceCoverage) -> bool {
        (route == self.route || route == coverage.source) && self.admits(coverage)
    }
}

/// Authenticating a collection header and matching the exact original request use the host's receipts.
pub trait ProgressCapture<Row> {
    fn accepts_readback(
        &self,
        context: &NativeReadContext,
        coverage: &StateSourceCoverage,
        observed: usize,
        read_complete: bool,
    ) -> bool;
    fn accepts_point(&self, context: &NativeReadContext, source: &str, row: &Row) -> bool;

    fn accepts_progress(
        &self,
        context: &NativeReadContext,
        coverage: &StateSourceCoverage,
        rows: &[Row],
        read_complete: bool,
    ) -> bool {
        self.accepts_readback(context, coverage, rows.len(), read_complete)
            && rows.iter().all(|row| self.accepts_point(context, &coverage.source, row))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceProgressSnapshot<Focus, Row> {
    pub source: String,
    pub context: NativeReadContext,
    pub coverage: StateSourceCoverage,
    pub result: Focus,
    pub observations: Vec<Row>,
}

impl<Focus, Row> MaintenanceProgressSnapshot<Focus, Row> {
    pub fn into_read(self) -> FocusedRequestRead<Row, Focus> {
        let Self { context, coverage, result, observations, .. } = self;
        FocusedRequestRead { context, coverage, outcome: result, observations }
    }
}

impl<Focus: ProgressCapture<Row>, Row> MaintenanceProgressSnapshot<Focus, Row> {
    /// Refuses rows that don't belong to the request or to the source that was read.
    pub fn from_read(read: FocusedRequestRead<Row, Focus>) -> Result<Self> {
        let FocusedRequestRead { context, coverage, outcome, observations } = read;
        let snapshot = Self { source: coverage.source.clone(), context, coverage, result: outcome, observations };
        snapshot.is_valid().then_some(snapshot).ok_or_else(|| CollectionStop::InvalidPage.error())
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    /// The original membership rules survive a partial warehouse readback.
    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        self.coverage.source == self.source
            && self.result.accepts_progress(&self.context, &self.coverage, &self.observations, read_complete)
    }
}

impl<Request, Row> MaintenanceProgressSnapshot<crate::request_work::FocusedRequestResult<Request>, Row> {
    pub fn redact_for_sharing(
        &mut self,
        source: &str,
        rows: &mut impl crate::redact::ShareRows<Row = Row>,
        mut redact_request: impl FnMut(&mut Request, Option<&NativeIdentity>),
        mut redact_row_statement: impl FnMut(&mut Row, &dyn Fn(&mut NativeIdentity)),
    ) -> Result<()>
    where
        crate::request_work::FocusedRequestResult<Request>: ProgressCapture<Row>,
    {
        use crate::redact::{redact_partition, redact_read_context, redact_target};
        use culprit_model::{hide_secrets, redact::redact_native_identity};

        if source != self.source || !self.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        hide_secrets([&mut self.source]);
        self.coverage.source.clone_from(&self.source);
        redact_read_context(&mut self.context);
        if let Some(focus) = &mut self.result.focus {
            redact_target(&mut focus.target);
            redact_partition(&mut focus.partition);
            hide_secrets(focus.epoch.as_mut());
            if let Some(statement) = &mut focus.statement_identity {
                redact_native_identity(statement);
            }
            redact_request(&mut focus.original, focus.statement_identity.as_ref());
        }
        for row in &mut self.observations {
            rows.observation(row);
            redact_row_statement(row, &|id| redact_native_identity(id));
        }
        self.is_valid().then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCES: ProgressSources =
        ProgressSources { route: "progress", views: &["vacuum", "index"], empty: "nothing" };

    /// An empty search names no view. So its progress may not say that one of them had nothing.
    #[test]
    fn progress_names_the_view_that_had_it_or_the_search_without_any() {
        let coverage = |source: &str, records| StateSourceCoverage::collected(source.into(), records);
        for name in ["progress", "vacuum", "index"] {
            assert!(SOURCES.recognizes(name), "{name}");
        }
        assert!(!SOURCES.recognizes("nothing") && !SOURCES.recognizes("locks"));
        assert!(SOURCES.admits(&coverage("index", 1)) && SOURCES.admits(&coverage("vacuum", 0)));
        assert!(SOURCES.admits(&coverage("nothing", 0)));
        assert!(!SOURCES.admits(&coverage("nothing", 1)), "a row has to come from a view");
        assert!(!SOURCES.admits(&coverage("locks", 0)));

        let matches = |route: &str, source: &str| SOURCES.matches_header(route, &coverage(source, 1));
        assert!(matches("progress", "index") && matches("index", "index"));
        assert!(!matches("vacuum", "index"), "two views in one header");
        assert!(!matches("progress", "locks") && !matches("locks", "locks"));
    }
}
