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
    let actor = origin.actor;
    let numeric_key = format!("{}:{}", actor.session.id, actor.request.as_ref().ok_or_else(invalid_data)?.id);
    let unverified = frame.grants.iter().any(|row| {
        row.identity.id == numeric_key
            && row.request.as_ref().is_none_or(|request| {
                &request.key != actor || request.statement_identity.as_ref() != Some(origin.statement_identity)
            })
    });
    let database = origin.target.database().ok_or_else(invalid_data)?;
    let mut subjects = frame.grants.iter().filter(|row| {
        row.identity.id == numeric_key
            && row.request.as_ref().is_some_and(|request| {
                &request.key == actor && request.statement_identity.as_ref() == Some(origin.statement_identity)
            })
            && row.is_admission_participant(&database.database)
    });
    let subject = subjects.next().cloned();
    if subjects.next().is_some() {
        return Err(invalid_data());
    }
    let mut peers = Vec::new();
    frame.grants.retain(|row| {
        let Some(subject) = &subject else { return false };
        if row.identity == subject.identity {
            return true;
        }
        if subject.shares_admission_resource(row, &database.database) {
            peers.push(row.identity.clone());
            return true;
        }
        false
    });
    let participants = frame
        .grants
        .iter()
        .filter_map(|grant| grant.request.as_ref())
        .map(|request| (&request.key, &request.statement_identity))
        .collect::<BTreeSet<_>>();
    frame.activity.records.retain(|row| participants.contains(&(&row.facts.key, &row.facts.statement_identity)));
    Ok(match subject {
        Some(grant) => GrantParticipants::Observed { subject: grant.identity, resource: grant.resource, peers },
        None if unverified => GrantParticipants::Unverified,
        None => GrantParticipants::NotObserved,
    })
}

#[cfg(test)]
pub(crate) mod tests;
