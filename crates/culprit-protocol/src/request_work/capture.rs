//! A request-bound point carries its own observed role and the exact native request it followed.
use super::{FocusedRequestOutcome, RequestOrigin, RequestWorkEvidence};
use crate::{
    DatasetFields, DiagnosticEvidenceRef, NativeReadContext, StateSnapshotDescription,
    activity::{ActivityFocusSource, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession, RequestSubject},
};
use culprit_model::{
    ActivityKey, MeasurementScope, NativeIdentity, ObservationBounds, Result, SourceState, StateSourceCoverage,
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

impl<Row> FocusedRequestResult<Row> {
    /// The request that the read asked about, if the whole read found it, and at work on the same statement.
    pub fn found<D>(&self, snapshot: &StateSnapshotDescription<D>) -> Result<Option<&ActivityRequestFocus<Row>>> {
        let is_whole = snapshot.records == 1 && snapshot.coverage_state()? == SourceState::Collected;
        let is_there =
            self.binding == FocusedRequestBinding::Matched && self.membership == FocusedRequestMembership::Observed;
        Ok(self.focus.as_deref().filter(|_| is_whole && is_there))
    }

    /// The request that the read asked about, if it was over by then.
    pub fn gone(&self) -> Option<&ActivityRequestFocus<Row>> {
        self.focus.as_deref().filter(|_| self.binding.is_gone())
    }
}

impl<N: RequestSession, L: ActivityLock> FocusedRequestResult<RequestPoint<N, L>> {
    pub fn outcome(&self) -> FocusedRequestOutcome {
        FocusedRequestOutcome { binding: self.binding, membership: self.membership }
    }

    pub fn is_valid_header<D>(&self, snapshot: &StateSnapshotDescription<DatasetFields<D>>) -> bool {
        let [coverage] = snapshot.sources.as_slice() else { return false };
        matches!(snapshot.dataset, DatasetFields::MaintenanceProgress | DatasetFields::CurrentRequestWork)
            && snapshot.is_valid()
            && self.outcome().matches_coverage(coverage)
            && match &self.focus {
                None => self.binding == FocusedRequestBinding::Independent,
                Some(focus) => {
                    self.binding != FocusedRequestBinding::Independent
                        && focus.is_valid()
                        && ObservationBounds::new(&focus.original_observed_at, &snapshot.observed_until).is_some()
                }
            }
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
        self.outcome().accepts_readback(coverage, observed, read_complete) && self.accepts_read(context, coverage)
    }

    pub fn is_valid_source<D>(
        &self,
        source: &impl RequestCapture<D, RequestPoint<N, L>>,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
    ) -> bool {
        self.verified_context(source, snapshot).is_some()
    }

    /// Validate the stored receipt first. Use exactly its clock, role and original partition for the point.
    pub fn verified_context<D>(
        &self,
        source: &impl RequestCapture<D, RequestPoint<N, L>>,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
    ) -> Option<NativeReadContext> {
        if !self.is_valid_header(snapshot) || !source.matches_recorded_request(snapshot, self) {
            return None;
        }
        let context = self.read_context(source, snapshot);
        self.accepts_read(&context, &snapshot.sources[0]).then_some(context)
    }

    /// Current work and maintenance are observations of the database, also if its server is shared. Only a question about
    /// a request of a whole server brings one of the server.
    pub fn accepts_sample(&self, source: &str, sample: crate::ObservedSample<'_>) -> bool {
        let scope = match self.focus.as_deref().and_then(ActivityRequestFocus::subject) {
            Some(RequestSubject::Server) => MeasurementScope::Server,
            Some(RequestSubject::Database) | None => MeasurementScope::Database,
        };
        self.membership == FocusedRequestMembership::Observed
            && sample.source.as_str() == source
            && sample.is_plain_at(scope)
    }

    pub fn accepts_read(&self, context: &NativeReadContext, coverage: &StateSourceCoverage) -> bool {
        let asked = self.focus.as_deref().map(ActivityRequestFocus::request_origin);
        self.is_valid_for(context) && (!coverage.complete_scope || knows_its_server(asked, context))
    }

    pub fn read_context<D>(
        &self,
        source: &impl ActivityFocusSource,
        snapshot: &StateSnapshotDescription<D>,
    ) -> NativeReadContext {
        let (target, partition) = source.target_partition();
        snapshot.read_context(target, partition, self.database_writable)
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

/// Where a server hides its start, only a question about one of its sessions can have a whole answer.
fn knows_its_server(asked: Option<RequestOrigin<'_>>, context: &NativeReadContext) -> bool {
    context.has_qualified_local_owner() || asked.is_some_and(|request| request.follows_scope(context))
}

#[cfg(test)]
mod tests;
