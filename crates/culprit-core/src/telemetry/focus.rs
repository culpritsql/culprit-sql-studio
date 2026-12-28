//! A focused native lookup names one authenticated original participant, never a new broad population.

use super::{ActivityObservation, CollectionDescription, Deserialize, Result, Serialize, TS};
use culprit_model::{ObservationBounds, error_detail::CollectionStop};
use culprit_protocol::activity::{ActivityFocusSource, OriginalActivity};
use culprit_protocol::{
    ActivitySnapshotDescription, CollectionTarget, DiagnosticEvidenceRef, SourcePartition, TelemetryStream,
};

mod blocking;
mod built_from;
pub use built_from::{ProvableHere, is_proven, originals_of_read};
mod current_request_work;
#[cfg(test)]
pub(in crate::telemetry) mod mssql;
mod plan;
mod policy;
pub use policy::RequestFocusPolicy;
mod recorded;
pub use recorded::RecordedExecutionFocus;
mod question;
pub use plan::{DiagnosticFocusPlan, QuestionStart, plan_from_later_row};
pub use question::{DiagnosticFocus, EngineFocus};

pub type ActivityRequestFocus = culprit_protocol::activity::ActivityRequestFocus<ActivityObservation>;
pub type ActivityWaitFocus = culprit_protocol::activity::ActivityWaitFocus<ActivityObservation>;

impl ActivityFocusSource for CollectionDescription {
    fn activity_snapshot(&self) -> Option<&ActivitySnapshotDescription> {
        self.observation.activity()
    }

    fn original_activity(&self) -> Option<OriginalActivity<'_>> {
        Some(OriginalActivity {
            source: &self.source,
            snapshot: self.activity_snapshot()?,
            scope_id: self.captured_range().ok()?.scope_id,
        })
    }
}

#[cfg(test)]
mod tests;
