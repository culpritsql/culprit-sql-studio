//! What an engine's question, its read or its answer is made from. All of it is still here, and the engine checks it.
use super::*;

impl CaptureStore {
    /// The poll that `built` names, after its engine found in it what `built` says, and in the later row if it names one.
    /// `None` if it names no earlier capture for its engine to check.
    pub(in crate::collector::diagnostics) fn verify_built_from(
        &mut self,
        built: &impl ProvableHere,
    ) -> Judged<Option<DiagnosticInput>> {
        let Some(from) = built.built_from() else { return Ok(None) };
        if !from.poll.is_valid() {
            return Err(rule_broken!());
        }
        let poll = self.diagnostic_input(&from.poll.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
        if poll.parent != from.poll || !poll.source.is_poll() {
            return Err(rule_broken!());
        }
        let row = from.selection.later_row().map(|reference| self.diagnostic_reference(reference)).transpose()?;
        let row = row.as_ref().map(|(source, row)| (source, &row.record));
        if !is_proven(built, &poll.activity_frame()?, row)? {
            return Err(rule_broken!());
        }
        Ok(Some(poll))
    }

    /// `false` if the selection names no earlier capture for its engine to check.
    pub(crate) fn authenticate_own_selection(&mut self, selection: &CollectionSelection) -> Result<bool> {
        let Some(target) = selection.snapshot_target() else { return Ok(false) };
        Ok(self.verify_built_from(target)?.is_some())
    }
}
