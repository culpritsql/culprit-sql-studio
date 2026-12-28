//! Turn a finished native read into a capture or a snapshot that passes Core's own checks.
//!
//! Only Core and the selected projections in Provider Roster can construct a capture here.
//! A projection supplies the admitted engine and maps its own rows to application types.
//! The engine's host has already settled the read by this point.
mod activity;
mod request_work;
mod workload;

pub use activity::{activity_frame, blocking_frame};
pub use request_work::{current_work_frame, current_work_snapshot, request_frame};
pub use workload::split_workload;

use crate::telemetry::{CollectionDescription, SourceReadFocus, SourceReadQuestion};
use culprit_model::{Result, StateSourceCoverage};
use culprit_protocol::NativeReadContext;

/// The header of an answer to a question. `asked` is what the reader really read, so a focus can't relabel its result.
pub fn read_description(
    focus: &SourceReadFocus,
    asked: SourceReadQuestion,
    context: NativeReadContext,
    coverage: StateSourceCoverage,
) -> Result<CollectionDescription> {
    focus.snapshot_description(asked, context, coverage)
}

/// One row that an engine keeps in its own form. It's refused if the fact isn't valid under this source and this key.
pub fn engine_sample(
    source: impl Into<culprit_protocol::ObservedSourceId>,
    key: String,
    fact: impl Into<crate::facts::EngineFact>,
) -> Result<crate::Observation> {
    crate::Observation::checked_engine_sample(source, key, fact)
}

#[cfg(test)]
mod tests;
