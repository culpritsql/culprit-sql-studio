//! A request-bound point carries its own observed role and the exact native request it followed.
use super::{FocusedRequestOutcome, RequestWorkEvidence};
use crate::{
    DatasetFields, DiagnosticEvidenceRef, MAX_FOCUSED_REQUEST_OBSERVATIONS, NativeReadContext,
    StateSnapshotDescription,
    activity::{ActivityFocusSource, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
};
use culprit_model::{
    ActivityKey, NativeIdentity, ObservationBounds, StateSourceCoverage,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Bind the proposed receipt and clock to the original source's typed header and native profile.
/// Partition consistency checks this binding before the enclosing source is itself authenticated.
pub trait RequestCapture<D, Row>: ActivityFocusSource {
    fn matches_recorded_request(
        &self,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
        result: &FocusedRequestResult<Row>,
    ) -> bool;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct FocusedRequestResult<Row> {
    /// Retained once in the source descriptor. It is absent for an independent live point.
    pub focus: Option<Box<ActivityRequestFocus<Row>>>,
    /// Native role observed by this read, not the original role, login permissions or configured routing intent.
    pub database_writable: Option<bool>,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
}

impl<N: RequestSession, L: ActivityLock> FocusedRequestResult<RequestPoint<N, L>> {
    fn outcome(&self) -> FocusedRequestOutcome {
        FocusedRequestOutcome { binding: self.binding, membership: self.membership }
    }

    pub fn is_valid_header<D>(&self, snapshot: &StateSnapshotDescription<DatasetFields<D>>) -> bool {
        let [coverage] = snapshot.sources.as_slice() else { return false };
        matches!(snapshot.dataset, DatasetFields::MaintenanceProgress | DatasetFields::CurrentRequestWork)
            && snapshot.is_valid()
            && self.matches_coverage(coverage)
            && match &self.focus {
                None => self.binding == FocusedRequestBinding::Independent,
                Some(focus) => {
                    self.binding != FocusedRequestBinding::Independent
                        && focus.is_valid()
                        && ObservationBounds::new(&focus.original_observed_at, &snapshot.observed_until).is_some()
                }
            }
    }

    fn matches_coverage(&self, coverage: &StateSourceCoverage) -> bool {
        coverage.records as usize <= MAX_FOCUSED_REQUEST_OBSERVATIONS
            && self.outcome().fits_coverage(coverage.records, coverage.state)
    }

    /// The native receipt owns the original membership. A partial readback can omit a point
    /// but cannot exceed the recorded population or turn a missing point into a complete read.
    pub fn accepts_readback(
        &self,
        context: &NativeReadContext,
        coverage: &StateSourceCoverage,
        observed: usize,
        read_complete: bool,
    ) -> bool {
        observed <= coverage.records as usize
            && (!read_complete || observed == coverage.records as usize)
            && coverage.is_valid()
            && self.matches_coverage(coverage)
            && self.accepts_read(context, coverage)
    }

    pub fn is_valid_source<D>(
        &self,
        source: &impl RequestCapture<D, RequestPoint<N, L>>,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
    ) -> bool {
        self.is_valid_header(snapshot)
            && source.matches_recorded_request(snapshot, self)
            && self.accepts_read(&self.read_context(source, snapshot), &snapshot.sources[0])
    }

    pub fn accepts_read(&self, context: &NativeReadContext, coverage: &StateSourceCoverage) -> bool {
        self.is_valid_for(context) && (context.has_qualified_local_owner() || !coverage.complete_scope)
    }

    pub fn read_context<D>(
        &self,
        source: &impl ActivityFocusSource,
        snapshot: &StateSnapshotDescription<D>,
    ) -> NativeReadContext {
        let (target, partition) = source.target_partition();
        NativeReadContext {
            target: target.clone(),
            partition: partition.clone(),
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

    pub fn matches_work(&self, context: &NativeReadContext, work: &impl RequestWorkEvidence) -> bool {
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
