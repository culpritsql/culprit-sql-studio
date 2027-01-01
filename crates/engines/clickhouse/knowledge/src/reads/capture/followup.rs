//! One execution that the log of queries has kept, with what explains it.
use super::*;
use crate::{
    evidence::{ClickHouseRequestIdentity, names_table},
    reads::{
        decode_response,
        execution::{ExecutionRow, RecordedExecution},
    },
};

pub(super) fn required_queries(focus: &ClickHouseInvestigation) -> u32 {
    IDENTITY_READS + 1 + u32::from(focus.table.is_some())
}

impl<S: Session> CaptureReader<S> {
    pub(super) async fn followup(
        &mut self,
        focus: &ClickHouseInvestigation,
        owner: &Identity,
        window: &Window,
        target: &DatabaseIdentity,
    ) -> Result<CapturedSamples> {
        if target != &focus.target {
            return Err(CollectionStop::SourceChanged.error());
        }
        let labels = self.client.endpoint_labels().to_owned();
        let about = |focus, execution| Asked {
            max_plan_bytes: self.budget.max_plan_bytes,
            recorded: Some(Recorded { focus, execution }),
            ..Asked::about(owner, window, &labels)
        };
        // Without the execution itself, nothing else is worth asking.
        let read = &RecordedExecution::SAVED;
        let asked = about(focus, None);
        let (answer, _) = read.answer(&self.client, &asked, window, 1, &mut self.effort).await?;
        let mut found = decode_response::<ExecutionRow>(&answer)?.into_iter();
        let Some(execution) = found.next() else { return Err(CollectionStop::RetentionGap.error()) };
        if found.next().is_some() {
            return Err(CollectionStop::InvalidPage.error());
        }
        let mut out = CapturedSamples::default();
        out.add(&read.read, read.rows(&answer, &asked, window, 1)?)?;
        if let Some(table) = &focus.table
            && !names_table(&execution.tables, &target.database, table)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let most = self.budget.max_snapshot_rows - 1;
        let others =
            RecipeKind::RecordedExecution.sent().filter(|other| other.read.source.name != read.read.source.name);
        // What led here can have only the time of another log. The log of queries has those of the execution itself.
        let ExecutionRow { started_us, ended_us, .. } = execution;
        let request = ClickHouseRequestIdentity { started_us, ended_us, ..focus.request.clone() };
        let focus = ClickHouseInvestigation { request, ..focus.clone() };
        let asked = about(&focus, Some(&execution));
        out.add_lists(self.lists(others, &asked, most).await?, most)?;
        Ok(out)
    }
}
