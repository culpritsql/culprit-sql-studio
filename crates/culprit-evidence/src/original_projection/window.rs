//! Bound all inputs before constructing row projections or selecting a revision.
//! The caller owns receipt authentication and the source-specific test for native history.
use super::{OriginalProjection, invalid};
use chrono::{DateTime, Utc};
use culprit_model::derived_diagnosis::{
    CollectedAnalysisLimit, CollectedAnalysisLimitation, CollectedQueryInput, CollectedQueryPopulation,
    runtime::CapturedTotals,
};
use culprit_model::workload::{
    PlanVariant, QueryStat, Workload,
    share::{RankedStatements, StatementsWithoutText},
};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error, serialization::JsonSizeError};
use culprit_protocol::{
    CapturedRange, IntervalRecording, MAX_COLLECTED_WINDOW_INPUT_BYTES, MAX_COLLECTED_WINDOW_INPUTS,
    MAX_COLLECTED_WINDOW_ROWS, PublishedResourceWindow,
};
use serde::Serialize;
use std::ops::Range;

pub mod comparison;
pub mod history;
pub mod identity;
mod merge;
pub mod populations;
mod revisions;
pub mod scope;
mod sections;
use revisions::WindowSelection;
pub use revisions::history_supersessions;
pub use sections::{SelectedWindow, StatementRanking, WindowCatalog};

#[cfg(test)]
mod tests;

/// One admitted execution population. The caller retains its concrete workload,
/// including native plan attachments, through both period and whole-window merges.
pub struct PreparedPopulation<W> {
    pub population: CollectedQueryPopulation,
    pub totals: Option<CapturedTotals>,
    pub query_inputs: Vec<CollectedQueryInput>,
    pub workload: Option<W>,
    /// The ranking of an interval that has no workload, such as one in which nothing ran.
    pub ranked: Option<RankedStatements>,
    /// What only the page of the hour says.
    pub without_text: Option<StatementsWithoutText>,
    pub partial: bool,
    pub limitations: Vec<CollectedAnalysisLimitation>,
}

impl<W> PreparedPopulation<W> {
    /// Whether the history answers for the whole interval that no statement of an application ran. An interval without a
    /// workload that doesn't prove this has a gap: its measurements weren't all read, none of them could be used, or the
    /// source may not have recorded all the time.
    pub fn nothing_ran(&self, recording: IntervalRecording) -> bool {
        let waited = |one: &CollectedAnalysisLimitation| one.reason == CollectedAnalysisLimit::WaitWithoutRuntime;
        recording == IntervalRecording::Throughout
            && self.totals.as_ref().is_some_and(CapturedTotals::is_empty)
            && !self.limitations.iter().any(waited)
    }
}

type MeasuredWorkload<P, C, R, W> = Workload<P, C, PlanVariant<R>, W>;
type Population<P, C, R, W> = PreparedPopulation<MeasuredWorkload<P, C, R, W>>;
type NativeQuery<F, C, R, W> = Query<culprit_model::plan::PlanWire<F>, C, R, W>;
type Query<P, C, R, W> = QueryStat<P, C, PlanVariant<R>, W>;

fn time(value: &str) -> Result<DateTime<Utc>> {
    culprit_model::parse_utc_instant(value).map_err(|_| locate_error!(invalid()))
}

pub fn hours(from: &str, until: &str) -> Result<f64> {
    let elapsed = time(until)?.signed_duration_since(time(from)?);
    let elapsed = elapsed.to_std().map_err(|_| locate_error!(invalid()))?;
    let hours = elapsed.as_secs_f64() / 3600.0;
    if hours <= 0.0 {
        return Err(locate_error!(invalid()));
    }
    Ok(hours)
}

pub struct WindowRequest<'a> {
    requested: &'a PublishedResourceWindow,
    bounds: Range<DateTime<Utc>>,
    inputs: usize,
}

/// The native owner decides whether the scope is stable across observations. Without that
/// guarantee every receipt stays separate, even when two intervals have the same native ID.
pub struct NativeInterval {
    pub captured: CapturedRange,
    pub qualified: bool,
}

impl<'a> WindowRequest<'a> {
    /// Count repeated inputs and rows before any deduplication. No archive access or cloning is required.
    pub fn admit<'row, Source: Serialize + 'row, Row: Serialize + 'row, Rows>(
        requested: &'a PublishedResourceWindow,
        originals: impl ExactSizeIterator<Item = (&'row Source, Rows)>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self>
    where
        Rows: ExactSizeIterator<Item = &'row Row>,
    {
        check()?;
        let bounds = requested.bounds().ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        let inputs = originals.len();
        if inputs > MAX_COLLECTED_WINDOW_INPUTS {
            return Err(DeliveryProblem::Capacity.error());
        }
        let mut remaining_rows = MAX_COLLECTED_WINDOW_ROWS;
        let mut remaining_bytes = MAX_COLLECTED_WINDOW_INPUT_BYTES;
        for (source, rows) in originals {
            check()?;
            remaining_rows = remaining_rows.checked_sub(rows.len()).ok_or_else(|| DeliveryProblem::Capacity.error())?;
            admit_input(source, &mut remaining_bytes)?;
            for row in rows {
                check()?;
                admit_input(row, &mut remaining_bytes)?;
            }
        }
        Ok(Self { requested, bounds, inputs })
    }

    /// Keep selected originals and their qualified scopes together through revision choice.
    /// Caller indices still refer to the unfiltered catalog population.
    pub fn select<'row, D: history::index::HistoryDomain>(
        &self,
        originals: &[history::index::HistoryOriginal<'row, D>],
        check: &dyn Fn() -> Result<()>,
    ) -> Result<SelectedWindow<'row, D>> {
        if originals.len() != self.inputs {
            return Err(locate_error!(invalid()));
        }
        let mut candidates = revisions::Candidates::default();
        let mut inputs = Vec::with_capacity(self.inputs);
        for (index, &original) in originals.iter().enumerate() {
            check()?;
            let (input, interval) = history::index::HistoryInput::<D>::admit(original)?.unzip();
            inputs.push(input);
            candidates.include(index, original.original(), original.is_read_complete(), interval, &self.bounds)?;
        }
        let WindowSelection { selected, superseded, gaps } = candidates.select(check)?;
        let selected = selected
            .into_iter()
            .map(|index| inputs.get_mut(index).and_then(Option::take).ok_or_else(|| locate_error!(invalid())))
            .collect::<Result<_>>()?;
        Ok(SelectedWindow { inputs: selected, requested: self.requested.clone(), superseded, gaps })
    }
}

fn admit_input(value: &impl serde::Serialize, remaining: &mut usize) -> Result<()> {
    let bytes = culprit_model::serialization::json_size(value, *remaining).map_err(|error| match error {
        JsonSizeError::LimitExceeded => DeliveryProblem::Capacity.error(),
        JsonSizeError::Serialization => locate_error!(DeliveryProblem::Integrity.error()),
    })?;
    *remaining = remaining.checked_sub(bytes).ok_or_else(|| DeliveryProblem::Capacity.error())?;
    Ok(())
}
