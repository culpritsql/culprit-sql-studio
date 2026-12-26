//! Native wait meaning comes only from the selected authenticated capture. Sparse waits are lower bounds.

use super::{OriginalProjection, invalid};
use culprit_model::{
    Result,
    derived_diagnosis::{
        CollectedAnalysisLimit, CollectedAnalysisLimitation,
        runtime::{CountedWaits, window::admit_limit},
    },
    locate_error,
    runtime_measurement::WaitMeasurement,
    waits::{QueryWaitCoverage, RecordedWait, WaitClass, WaitStat, WaitSum, compare_wait_duration},
    workload::{QueryStat, RecordedWaits, family::UnreadWork, share::WorkMeasure},
};
use culprit_protocol::{
    ExportedRecord, TelemetryStream,
    wait_semantics::{QueryWaitSemantics, WaitCaptureCoverage, WaitCaptureState, WaitDisposition},
};
use std::collections::{BTreeMap, btree_map::Entry};

mod total;
use total::WaitTotal;

/// The native owner resolves definition references and exact runtime/plan joins.
/// Only the dictionary recorded with this capture can classify its wait observations.
pub struct WaitProjection<'a> {
    semantics: Option<&'a QueryWaitSemantics>,
    /// Every wait row of the period was read.
    all_read: bool,
    complete: bool,
}

impl<'a> WaitProjection<'a> {
    pub fn new<D: culprit_protocol::RetainedRecord>(
        capture: &OriginalProjection<'_, D>,
        semantics: Option<&'a QueryWaitSemantics>,
        joins_complete: bool,
        limitations: &mut Vec<CollectedAnalysisLimitation>,
    ) -> Self {
        let mut report = |reason| limitations.push(CollectedAnalysisLimitation::new(None, reason));
        // Current configuration cannot erase historical rows or qualify their recording interval.
        match semantics {
            None => report(CollectedAnalysisLimit::WaitSemanticsUnavailable),
            Some(semantics) => {
                match semantics.capture {
                    WaitCaptureState::Enabled => (),
                    WaitCaptureState::Disabled => report(CollectedAnalysisLimit::WaitCaptureDisabled),
                    WaitCaptureState::Unavailable => report(CollectedAnalysisLimit::WaitCaptureUnavailable),
                }
                if semantics.coverage == WaitCaptureCoverage::Unverified {
                    report(CollectedAnalysisLimit::WaitIntervalCoverageUnverified);
                }
            }
        }
        // A selected, published empty batch is complete. An unselected or missing family is unknown.
        let family_complete = super::references::stream_complete(capture, TelemetryStream::QueryWaits);
        if !family_complete {
            report(CollectedAnalysisLimit::WaitFamilyIncomplete);
        }
        let qualified = semantics.is_some_and(|meaning| meaning.coverage == WaitCaptureCoverage::Qualified);
        Self { semantics, all_read: family_complete, complete: qualified && family_complete && joins_complete }
    }

    /// What the source recorded for all statements together, to say how much of it one statement has. That share is also
    /// right when waits weren't captured all the time, because this leaves out every statement's waits alike. `None`
    /// when a row is missing or can't be counted. A row without its number only withholds its own kind of wait.
    pub fn recorded<'r>(&self, rows: impl IntoIterator<Item = &'r WaitMeasurement>) -> Option<CountedWaits> {
        let semantics =
            self.semantics.filter(|meaning| self.all_read && meaning.capture != WaitCaptureState::Unavailable)?;
        let mut known = BTreeMap::<WaitClass, WaitTotal>::new();
        let mut unassigned = WaitTotal::default();
        let mut unread = BTreeMap::<WaitClass, u32>::new();
        for row in rows {
            let total = match semantics.categories.get(&row.category)?.disposition {
                WaitDisposition::Ignore => continue,
                WaitDisposition::Analyze(class) if row.total.is_none() => {
                    row.key.references.is_resolved().then_some(())?;
                    *unread.entry(class).or_default() += 1;
                    continue;
                }
                WaitDisposition::Unknown => &mut unassigned,
                WaitDisposition::Analyze(class) => known.entry(class).or_default(),
            };
            (total.add(row.total.as_ref()?, row.unit) && row.key.references.is_resolved()).then_some(())?;
        }
        let known_ms: BTreeMap<_, _> = known.into_iter().map(|(class, total)| (class, total.observed_ms())).collect();
        let unread = unread.into_iter().map(|(class, rows)| UnreadWork {
            measure: WorkMeasure::Wait { class },
            rows,
            known: known_ms.get(&class).copied().unwrap_or(0.0),
        });
        Some(CountedWaits {
            unread: unread.collect(),
            recorded: RecordedWaits { known_ms, unassigned_ms: unassigned.observed_ms() },
        })
    }

    /// Retain supported positive lower bounds and return whether this makes the workload partial.
    /// Omitted or inexact native rows remain available in the original analysis context.
    pub fn apply<P, C, V, W: From<WaitStat>, Row>(
        &self,
        query: &mut QueryStat<P, C, V, W>,
        rows: &[(&ExportedRecord<Row>, &WaitMeasurement)],
        limitations: &mut Vec<CollectedAnalysisLimitation>,
    ) -> bool {
        let Some(semantics) = self.semantics else { return !rows.is_empty() };
        let mut complete = self.complete;
        let mut totals = BTreeMap::<WaitClass, WaitTotal>::new();
        for (export, row) in rows {
            let class = match semantics.categories.get(&row.category).map(|meaning| meaning.disposition) {
                Some(WaitDisposition::Analyze(class)) => class,
                Some(WaitDisposition::Ignore) => continue,
                None | Some(WaitDisposition::Unknown) => {
                    complete = false;
                    limitations.push(CollectedAnalysisLimitation::of_row(
                        export.record_id.clone(),
                        CollectedAnalysisLimit::UnknownWaitCategory,
                    ));
                    continue;
                }
            };
            let total = totals.entry(class).or_default();
            if !row.total.as_ref().is_some_and(|waited| total.add(waited, row.unit)) {
                complete = false;
                limitations.push(CollectedAnalysisLimitation::of_row(
                    export.record_id.clone(),
                    CollectedAnalysisLimit::CounterPrecision,
                ));
            }
        }
        query.waits = category_waits(totals.into_iter().filter_map(|(class, total)| {
            let wait_ms = total.observed_ms();
            (wait_ms > 0.0).then_some((class, Some(wait_ms)))
        }));
        let classes = semantics
            .categories
            .values()
            .filter_map(|meaning| match meaning.disposition {
                WaitDisposition::Analyze(class) => Some((class.key(), class)),
                WaitDisposition::Ignore | WaitDisposition::Unknown => None,
            })
            .collect::<BTreeMap<_, _>>()
            .into_values()
            .collect();
        query.waits_coverage = Some(QueryWaitCoverage { classes, complete });
        !complete
    }
}

/// Merge only projected category totals from disjoint intervals of the same population.
/// An incomplete interval still contributes observed time but cannot establish absence.
/// Return whether merging itself lost precision, so the caller also marks the workload partial.
pub fn merge_disjoint_waits<P, C, V, W: RecordedWait + From<WaitStat>>(
    query: &mut QueryStat<P, C, V, W>,
    parts: &[QueryStat<P, C, V, W>],
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Result<bool> {
    let mut totals = BTreeMap::<WaitClass, Option<f64>>::new();
    let mut partial = false;
    for wait in parts.iter().flat_map(|part| &part.waits) {
        let class = wait.class().ok_or_else(|| locate_error!(invalid()))?;
        match totals.entry(class) {
            Entry::Vacant(slot) => {
                slot.insert(wait.duration_ms());
            }
            Entry::Occupied(mut slot) => {
                let total = match (*slot.get(), wait.duration_ms()) {
                    (Some(left), Some(right)) => match WaitSum::combine(left, right) {
                        WaitSum::Measured(sum) => Some(sum),
                        WaitSum::LowerBound(observed) => {
                            partial = true;
                            Some(observed)
                        }
                        WaitSum::Unavailable => return Err(locate_error!(invalid())),
                    },
                    _ => None,
                };
                slot.insert(total);
            }
        }
    }
    if partial {
        admit_limit(limitations, CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::CounterPrecision));
    }
    query.waits = category_waits(totals.into_iter());
    if let Some(coverage) = &mut query.waits_coverage {
        coverage.complete &= !partial
            && parts.iter().all(|part| {
                part.waits_coverage.as_ref().is_some_and(|next| next.complete && next.classes == coverage.classes)
            });
    }
    Ok(partial)
}

// A category is not an individual wait type. Exact native IDs and names remain in context.
fn category_waits<W: From<WaitStat>>(totals: impl Iterator<Item = (WaitClass, Option<f64>)>) -> Vec<W> {
    let mut totals = totals.collect::<Vec<_>>();
    totals.sort_by(|(a, left), (b, right)| {
        compare_wait_duration(*right, *left).then_with(|| a.category().cmp(b.category()))
    });
    totals
        .into_iter()
        .map(|(class, wait_ms)| {
            WaitStat { mechanism: None, category: Some(class), wait_type: None, wait_ms, tasks: None }.into()
        })
        .collect()
}

#[cfg(test)]
mod tests;
