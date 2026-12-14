//! Authentication and window projection of original activity observations.
use super::{
    ExportProjection, OriginalProjection, VerifiedOriginal, invalid,
    references::{ReferencedRows, validate_capture, verified_range},
};
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain, EvidenceFamily};
use culprit_model::{ActivityKey, Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    ActivityWaitOwner, DiagnosticCaptureRef, TelemetryStream, WindowActivityPoint, WindowNativeClock,
    activity::{
        ActivityFocusSource, ActivityFrameEntry, ActivityFrameEvidence, ActivityFrameRow, ActivityFrameSource,
        ActivityIndex, ActivityLock, ActivityPoint, ActivitySession, RequestPoint, RequestSession,
    },
    derived_diagnosis::DerivedIncidentQuery,
};

/// Session counts are distinct, while time maxima range over every measured request.
pub fn window<S: ActivitySession, L: ActivityLock, B>(
    rows: &ActivityIndex<'_, ActivityPoint<S, L>>,
    original: DiagnosticCaptureRef,
    native_clock: WindowNativeClock,
    read_complete: bool,
    blocking: Option<B>,
) -> WindowActivityPoint<B> {
    let waiting = |row: &ActivityPoint<S, L>| row.waiting_on_lock == Some(true);
    let elapsed = |value: &str| value.parse::<u64>().ok();
    let observations = rows.by_key().values();
    WindowActivityPoint {
        original,
        native_clock,
        read_complete,
        active_sessions: rows.sessions_with(|row| !row.idle),
        // A measured lock wait is positive evidence even when its owner is not visible.
        blocked_sessions: rows
            .sessions_with(|row| waiting(row) || row.blocking_owners().iter().any(ActivityWaitOwner::is_blocker)),
        idle_in_transaction_sessions: rows.sessions_with(|row| {
            row.idle && (row.open_transactions.is_some_and(|count| count > 0) || row.transaction_age_ms.is_some())
        }),
        waiting_on_lock_sessions: rows.sessions_with(waiting),
        max_elapsed_ms: observations.clone().filter_map(|row| row.elapsed_ms.as_deref().and_then(elapsed)).max(),
        max_wait_ms: observations
            .clone()
            .filter_map(|row| row.wait.as_ref()?.elapsed_ms.as_deref().and_then(elapsed))
            .max(),
        max_transaction_age_ms: observations
            .filter_map(|row| row.transaction_age_ms.as_deref().and_then(elapsed))
            .max(),
        blocking,
    }
}

impl<D: EvidenceDomain> EvidenceCapture<D>
where
    D::Source: ActivityFocusSource,
{
    /// Distinguish an unsupported selection from a malformed activity population.
    pub fn activity_original(&self) -> Result<VerifiedOriginal<'_, D>> {
        if !self.families().contains(&EvidenceFamily::ActivityObservations)
            || self.source().activity_snapshot().is_none()
        {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        validate_capture(self)?;
        self.verified_original()
    }
}

/// A report and its incident roles use one population in the ordinal order of
/// the original read, even if a warehouse delivered the rows out of order.
pub struct RecordedActivity<'a, Source, Point> {
    source: &'a Source,
    capture: &'a DiagnosticCaptureRef,
    points: ReferencedRows<'a, Point>,
}

impl<'a, Source: ActivityFocusSource, Point> RecordedActivity<'a, Source, Point> {
    pub fn bind<D>(
        original: &'a dyn OriginalProjection<ExportProjection<D::Row>>,
        observe: impl Fn(&'a D::Row) -> Option<&'a Point>,
    ) -> Result<Self>
    where
        D: EvidenceDomain<Source = Source>,
        D::Row: 'a,
    {
        let source = original.source();
        let snapshot = source.activity_snapshot().ok_or_else(|| locate_error!(invalid()))?;
        verified_range::<D>(original)?;
        let points =
            ReferencedRows::bind(original, TelemetryStream::ActivityObservations, snapshot.observations, |row| {
                observe(&row.record).ok_or_else(|| locate_error!(invalid()))
            })?;
        if points.entries().len() != original.records().len() {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { source, capture: original.original(), points })
    }

    pub fn source(&self) -> &'a Source {
        self.source
    }

    pub fn is_read_complete(&self) -> bool {
        self.points.is_read_complete()
    }

    pub fn rows(&self) -> Vec<ActivityFrameRow<'_, Point>> {
        self.points
            .entries()
            .iter()
            .map(|&(observation, ref reference)| ActivityFrameRow { observation, reference: Some(reference) })
            .collect()
    }
}

impl<Source, N, L> RecordedActivity<'_, Source, RequestPoint<N, L>>
where
    N: RequestSession + Clone,
    L: ActivityLock + Clone,
    Source: ActivityFrameSource<RequestPoint<N, L>>,
    Source::Record: From<RequestPoint<N, L>>,
{
    pub fn frame(&self) -> Result<ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>> {
        if !self.is_read_complete() {
            return ActivityFrameEvidence::new(self.source, &self.rows(), false);
        }
        // A complete read may prove absence. Bind even an empty roster to its original receipt.
        ActivityFrameEvidence::from_capture(
            self.source,
            self.capture,
            self.points.entries().iter().map(|(row, receipt)| (receipt, *row)),
        )
    }

    /// A frame-wide generation refusal also applies to an individually cited
    /// request. Use the same row for the identity, SQL, caller and receipt.
    pub fn incident_query<Cached>(&self, key: &ActivityKey) -> Result<Option<DerivedIncidentQuery<N, Cached>>> {
        let frame = self.frame()?;
        let row = frame.row(key).ok_or_else(|| locate_error!(invalid()))?;
        if !frame.has_session_generation_authority(&key.session) {
            return Ok(None);
        }
        let receipt = row.reference.ok_or_else(|| locate_error!(invalid()))?;
        Ok(Some(DerivedIncidentQuery::from_qualified_request(row.observation, receipt.clone())))
    }
}
