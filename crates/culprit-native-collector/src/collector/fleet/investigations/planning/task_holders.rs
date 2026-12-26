//! A paired-original question retains the exact paired originals. A later same-ID Activity row is not a prerequisite.

use super::*;

impl EvidencePlanner<'_> {
    pub(super) async fn paired_original_focus(
        &self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        primary: &DiagnosticEvidenceRef,
        activity_parent: &DiagnosticEvidenceRef,
    ) -> Planned<Box<DiagnosticFocus>> {
        let (primary_source, row) = self.original(outbox, target, primary).await?;
        self.original(outbox, target, activity_parent).await?;
        let original = self.poll(outbox, activity_parent).await?;
        let frame = original.activity_frame().map_err(Rejected::Rule)?;
        let plan = episode.plan_paired_original_focus(&primary_source, &row.record, primary, &frame);
        writers::ready(plan.map_err(Rejected::Rule)?)
    }
}
