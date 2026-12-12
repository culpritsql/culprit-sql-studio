//! Select original native grant participants before any guarded SQL enrichment.
use super::*;
use culprit_mssql_knowledge::request_work::memory::capture::{GrantLookup, GrantParticipants};
use culprit_protocol::request_work::RequestOrigin;

impl<R: NativeRead> ActivityReader<R> {
    pub(crate) async fn capture_grant_participants(
        &mut self,
        lookup: &GrantLookup,
    ) -> Result<(MemoryCapture, GrantParticipants)> {
        let origin = lookup.origin.as_origin();
        if super::super::RequestLocator::from_identity(origin.statement_identity).is_none() {
            return Err(invalid_data());
        }
        if origin.database_writable.is_none() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let mut frame = self.observe_memory_for(Some(lookup)).await?;
        let participants = select(&mut frame, origin)?;
        let original = if matches!(participants, GrantParticipants::Observed { .. }) {
            BTreeSet::from([origin.actor.clone()])
        } else {
            BTreeSet::new()
        };
        self.enrich_memory_for(&mut frame, &original).await?;
        Ok((frame.finish()?, participants))
    }
}
fn select(frame: &mut MemoryFrame, origin: RequestOrigin<'_>) -> Result<GrantParticipants> {
    let selected = GrantParticipants::retain_native(origin, &mut frame.grants).ok_or_else(invalid_data)?;
    let participants = frame
        .grants
        .iter()
        .filter_map(|grant| grant.request.as_ref())
        .map(|request| (&request.key, &request.statement_identity))
        .collect::<BTreeSet<_>>();
    frame.activity.records.retain(|row| participants.contains(&(&row.facts.key, &row.facts.statement_identity)));
    Ok(selected)
}

#[cfg(test)]
pub(crate) mod tests;
