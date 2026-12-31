//! An incident about something that no poll shows, such as the page that a task waits for. A later read opens it. A poll
//! without its request ends it, and so does another read of the same kind that looked for the trouble in vain long enough
//! afterwards.
use super::{
    CollectionDescription, DiagnosticEpisode, DiagnosticInvestigationIntent, DiagnosticRecoveryProof, DiagnosticScope,
    DiagnosticSignal, Result,
};
use crate::telemetry::{ActivityFrameEvidence, DiagnosticFocus, DiagnosticOriginalRow, plan_from_later_row};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeRecordIdentity,
    diagnostic_revision::{FocusPlan, RecoveryBasis, RevisionSignal},
};

/// The read that shows it, whatever its row is about.
pub(super) fn is_of_the_same_read(row: &NativeRecordIdentity, other: &NativeRecordIdentity) -> bool {
    use NativeRecordIdentity::Operational;
    matches!((row, other), (Operational { source, .. }, Operational { source: other, .. }) if source == other)
}

impl DiagnosticSignal {
    /// Whether both are the same trouble of the same request. Which of its tasks has the trouble doesn't matter. Another
    /// page has another holder, so that is another trouble.
    fn is_seen_again_in(&self, now: &Self) -> bool {
        let requests = self.seen_by_read().zip(now.seen_by_read());
        requests.is_some_and(|(before, now)| before.key == now.key) && self.is_same_trouble(now)
    }
}

impl DiagnosticEpisode {
    /// Whether this incident goes on with what a later read shows now, for a poll of this scope.
    pub(in crate::telemetry) fn goes_on_with(&self, now: &DiagnosticSignal, scope: &DiagnosticScope) -> bool {
        !self.lifecycle.has_ended() && self.is_known_in(scope) && self.signal.is_seen_again_in(now)
    }

    /// Whether this row of a later read shows the incident once more. `poll` is the one that the read was for.
    pub fn is_seen_again_by(
        &self,
        source: &CollectionDescription,
        row: &DiagnosticOriginalRow<'_>,
        poll: &ActivityFrameEvidence<'_>,
    ) -> Result<bool> {
        let now: FocusPlan<DiagnosticSignal> = plan_from_later_row(source, row.record, row.reference, poll)?;
        Ok(matches!(now, FocusPlan::Ready(now) if self.signal.is_seen_again_in(&now)))
    }

    /// The proof that its trouble is over although its request goes on: this read looked at the request, saw everything
    /// there, and the trouble has been away for as long as any wait may be before it is over. `None` if the read doesn't
    /// say all of that.
    pub fn ended_by_later_read(
        &self,
        source: &CollectionDescription,
        input: &DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'_>],
        poll: &ActivityFrameEvidence<'_>,
        intent: Option<&DiagnosticInvestigationIntent>,
    ) -> Result<Option<DiagnosticRecoveryProof>> {
        let Some(intent) = intent.filter(|intent| self.is_asked_about_by(&intent.focus)) else { return Ok(None) };
        let proof = DiagnosticRecoveryProof::CompleteScope { capture: input.clone() };
        if !self.matches_recovery_header(&proof, source, input, Some(intent))
            || intent.focus.found(source, [])?.is_none()
            || !self.is_absent_from(rows.iter().map(|row| row.reference))
        {
            return Ok(None);
        }
        for row in rows {
            if self.is_seen_again_by(source, row, poll)? {
                return Ok(None);
            }
        }
        Ok(Some(proof))
    }

    /// Whether none of these rows is the one that opened it. The rows alone can't say more, because another task of the
    /// request can have the same trouble.
    pub fn is_absent_from<'r>(&self, rows: impl IntoIterator<Item = &'r DiagnosticEvidenceRef>) -> bool {
        let opened_by = &self.first.native_key;
        rows.into_iter().all(|row| row.native_key != *opened_by)
    }

    /// Whether the read for this question looks at the request of an incident that only such a read shows.
    pub fn is_asked_about_by(&self, question: &DiagnosticFocus) -> bool {
        self.signal.seen_by_read().is_some_and(|seen| question.asks_about(seen.key))
    }

    pub(in crate::telemetry) fn is_from_its_server(&self, source: &CollectionDescription) -> bool {
        (&source.target, &source.partition) == (&self.scope.target, &self.scope.partition)
    }

    /// Whether this read is of the kind that opened it, of the same run of its server, and long enough afterwards.
    pub(super) fn can_end_in_later_read(&self, source: &CollectionDescription) -> bool {
        let RecoveryBasis::Population { quiet_for, .. } = self.signal.recovery_basis() else { return false };
        let quiet = source
            .looked_at()
            .and_then(|at| (at.datetime() - self.last_seen_at.datetime()).to_std().ok())
            .is_some_and(|quiet| quiet >= quiet_for);
        self.signal.seen_by_read().is_some()
            && source.finds_incidents()
            && source.original_poll().is_some()
            && self.is_from_its_server(source)
            && quiet
    }
}
