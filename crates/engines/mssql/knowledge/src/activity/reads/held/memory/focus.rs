//! Select original native grant participants before any guarded SQL enrichment.
use super::*;
use crate::request_work::{
    asked_texts::AskedTexts,
    memory::capture::{GrantLookup, GrantParticipants},
};
use culprit_protocol::request_work::RequestOrigin;

impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn capture_grant_participants(
        &mut self,
        lookup: &GrantLookup,
    ) -> Result<(MemoryCapture, GrantParticipants, Option<AskedTexts>)> {
        let origin = lookup.origin.as_origin();
        if super::super::RequestLocator::of(origin.work()).is_none() {
            return Err(invalid_data());
        }
        if !origin.is_placed() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let mut frame = self.observe_memory_for(CensusScope::of_request(&origin)?, Some(lookup)).await?;
        let participants = select(&mut frame, origin)?;
        let original = if matches!(participants, GrantParticipants::Observed { .. }) {
            BTreeSet::from([origin.actor.clone()])
        } else {
            BTreeSet::new()
        };
        let texts = self.read_asked_texts(&mut frame.activity, &original, lookup.ran.as_deref()).await?;
        Ok((frame.finish()?, participants, texts))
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
