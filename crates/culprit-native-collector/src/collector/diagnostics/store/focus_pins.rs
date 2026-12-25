//! Queued investigation parents share the existing capture pin owner; they never authorize native work.

use super::*;
use crate::collector::outbox::repository::pins;
use culprit_model::locate_error;
use culprit_model::{CaptureIdentity, error_detail::OutboxProblem, valid_digest};
use culprit_protocol::MAX_DIAGNOSTIC_EPISODES;

const OWNER_PREFIX: &str = "investigation:";

fn owner(key: &str) -> Result<String> {
    if !valid_digest(key) {
        return Err(locate_error!(integrity()));
    }
    Ok(format!("{OWNER_PREFIX}{key}"))
}

/// Keep the one completed control input until Fleet durably acknowledges this exact intent. The existing
/// investigation owner releases both prerequisites and the result, including after a lost completion ack.
pub(super) fn pin_source_read_result(
    tx: &CaptureTx<'_>,
    intent: &DiagnosticInvestigationIntent,
    result: &CaptureIdentity,
) -> Result<()> {
    if !intent.is_valid() || !matches!(intent.focus, DiagnosticFocus::SourceRead { .. }) {
        return Err(locate_error!(integrity()));
    }
    capture_journal::pin(tx, &owner(&intent.key()?)?, &result.observation_id)
}

impl CaptureStore {
    pub(super) fn pin_investigation_parent(&mut self, intent: &DiagnosticInvestigationIntent) -> Judged<()> {
        let owner = owner(&intent.key()?)?;
        self.verify_investigation_intent(intent)?;
        #[cfg(test)]
        if self.questions_only_of.as_ref().is_some_and(|incidents| !incidents.contains(&intent.episode_id)) {
            return Err(Rejected::Rule(locate_error!(integrity(), "diagnostic.pin.planted")));
        }
        let mut expected = intent
            .focus
            .references()
            .map(|reference| reference.capture.observation_id.clone())
            .collect::<BTreeSet<_>>();
        if let Some(owner) = &intent.shared_owner {
            expected.insert(owner.capture.observation_id.clone());
        }
        // Revalidation still needs the original native-cost artifact until this exact queued owner retires.
        if let Some(evidence) = intent.qualification.cost_evidence() {
            expected.insert(evidence.capture.observation_id.clone());
        }
        let query_limit = expected
            .len()
            .checked_add(1)
            .and_then(|limit| u32::try_from(limit).ok())
            .ok_or_else(|| locate_error!(integrity()))?;
        self.journal.with_accounted_tx(|transaction| {
            let parents = pins::targets(transaction, &owner, None, query_limit)?.into_iter().collect::<BTreeSet<_>>();
            if !parents.is_empty() {
                if parents == expected {
                    return Ok(());
                }
                return Err(locate_error!(integrity()));
            }
            if pins::count_owners(transaction, OWNER_PREFIX)? >= MAX_DIAGNOSTIC_EPISODES as u32 {
                return Err(locate_error!(problem(OutboxProblem::Capacity)));
            }
            for parent in expected {
                pins::pin_new(transaction, &owner, &parent)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub(super) fn investigation_parent_keys(&self) -> Result<Vec<String>> {
        let owners =
            self.journal.with_conn(|conn| pins::owners(conn, OWNER_PREFIX, (MAX_DIAGNOSTIC_EPISODES + 1) as u32))?;
        if owners.len() > MAX_DIAGNOSTIC_EPISODES {
            return Err(locate_error!(problem(OutboxProblem::Capacity)));
        }
        let mut keys = BTreeSet::new();
        for owner in owners {
            let key = owner
                .strip_prefix(OWNER_PREFIX)
                .filter(|key| valid_digest(key))
                .ok_or_else(|| locate_error!(integrity()))?;
            if !keys.insert(key.to_owned()) {
                return Err(locate_error!(integrity()));
            }
        }
        Ok(keys.into_iter().collect())
    }

    pub(super) fn release_investigation_parent(&mut self, key: &str) -> Result<()> {
        let owner = owner(key)?;
        self.journal.with_accounted_tx(|tx| capture_journal::unpin_owner(tx, &owner))
    }
}
