//! One request-bound native point shares original-source, membership and read-coverage rules across readers.
#[cfg(test)]
export_bindings!(FocusedRequestResult,);

use super::{
    ActivityRequestFocus, CollectionDescription, Deserialize, FocusedSnapshotHeader, Serialize, SnapshotCaptureHeader,
    SnapshotDataset, SourceObservation, StateSnapshotDescription, TS,
};
use culprit_model::{ActivityKey, coverage::StateSourceCoverage, identity::NativeIdentity, time::ObservationBounds};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext};

use culprit_protocol::MAX_FOCUSED_REQUEST_OBSERVATIONS;
use culprit_protocol::request_work::{FocusedRequestOutcome, RequestWorkEvidence};

use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct FocusedRequestResult {
    /// Retained once in the source descriptor. It is absent for an independent live point.
    pub focus: Option<Box<ActivityRequestFocus>>,
    /// Native role observed by this read, not the original role, login permissions or configured routing intent.
    pub database_writable: Option<bool>,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
}

impl FocusedRequestResult {
    fn outcome(&self) -> FocusedRequestOutcome {
        FocusedRequestOutcome { binding: self.binding, membership: self.membership }
    }

    pub fn is_valid_header(&self, snapshot: &StateSnapshotDescription) -> bool {
        snapshot.is_valid()
            && matches!(snapshot.dataset, SnapshotDataset::MaintenanceProgress | SnapshotDataset::CurrentRequestWork)
            && snapshot.sources.len() == 1
            && snapshot.records as usize <= MAX_FOCUSED_REQUEST_OBSERVATIONS
            && match &self.focus {
                None => self.binding == FocusedRequestBinding::Independent,
                Some(focus) => {
                    self.binding != FocusedRequestBinding::Independent
                        && focus.is_valid()
                        && ObservationBounds::new(&focus.original_observed_at, &snapshot.observed_until).is_some()
                }
            }
            && self.outcome().fits_coverage(snapshot.records, snapshot.sources[0].state)
    }

    /// Partition consistency delegates here; do not recurse through CollectionDescription::snapshot_read_context.
    pub fn is_valid_source(&self, source: &CollectionDescription, snapshot: &StateSnapshotDescription) -> bool {
        let expected = match &source.observation {
            SourceObservation::Snapshot {
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: None, .. })),
                scope: None,
                ..
            } => SnapshotDataset::MaintenanceProgress,
            SourceObservation::Snapshot {
                header:
                    Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(profile), .. })),
                scope: None,
                ..
            } => {
                if source.target.engine() != profile.engine()
                    || !profile.accepts_source(&source.source)
                    || snapshot.sources.iter().any(|coverage| !profile.accepts_source(&coverage.source))
                    || self.focus.as_deref().is_some_and(|focus| !profile.accepts_focus(focus))
                {
                    return false;
                }
                SnapshotDataset::CurrentRequestWork
            }
            _ => return false,
        };
        snapshot.dataset == expected
            && self.is_valid_header(snapshot)
            && self.is_valid_for(&self.read_context(source, snapshot))
            && snapshot
                .sources
                .iter()
                .all(|coverage| focused_request_coverage_fits_context(&self.read_context(source, snapshot), coverage))
    }

    pub fn read_context(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> NativeReadContext {
        NativeReadContext {
            target: source.target.clone(),
            partition: source.partition.clone(),
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
            database_writable: self.database_writable,
        }
    }

    pub fn is_valid_for(&self, context: &NativeReadContext) -> bool {
        self.database_writable == context.database_writable
            && self.focus.as_deref().is_none_or(ActivityRequestFocus::is_valid)
            && self.outcome().fits_context(self.focus.as_deref().map(ActivityRequestFocus::request_origin), context)
    }

    pub(crate) fn matches_work(&self, context: &NativeReadContext, work: &impl RequestWorkEvidence) -> bool {
        self.outcome().matches_work(self.focus.as_deref().map(ActivityRequestFocus::request_origin), context, work)
    }

    /// The same original request and statement must own the point; a current reader supplies no missing origin.
    pub fn matches_point(
        &self,
        context: &NativeReadContext,
        actor: &ActivityKey,
        statement: Option<&NativeIdentity>,
        observed_at: &str,
    ) -> bool {
        self.outcome().matches_point(
            self.focus.as_deref().map(ActivityRequestFocus::request_origin),
            context,
            actor,
            statement,
            observed_at,
        )
    }

    pub fn original_reference(&self) -> Option<&DiagnosticEvidenceRef> {
        self.focus.as_ref().map(|focus| &focus.parent)
    }

    pub fn expected_actor(&self) -> Option<&ActivityKey> {
        self.focus.as_ref().map(|focus| &focus.original.key)
    }
}

/// The current read's native owner never fills a missing original physical member.
pub fn focused_request_original_scope_matches(focus: &ActivityRequestFocus, context: &NativeReadContext) -> bool {
    focus.is_valid() && focus.request_origin().matches_scope(context)
}

/// Missing native facts remain unknown; any independently observed conflict still prevents reuse of the origin.
pub fn focused_request_scope_changed(focus: &ActivityRequestFocus, context: &NativeReadContext) -> bool {
    focus.request_origin().scope_changed(context)
}

pub(crate) fn focused_request_coverage_fits_context(
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
) -> bool {
    context.has_qualified_local_owner() || !coverage.complete_scope
}
