//! What a shared copy of a cleanup population says. It keeps the measured ages, their order and the ties.
use super::{RetentionCoverage, RetentionObservation, RetentionSnapshot};
use culprit_model::{Result, hide_secrets, i18n::Message, message, own_facts::ShareRead, redact::keep_state_word};
use culprit_protocol::CollectionStop;

fn redact_holder(holder: &mut RetentionObservation) {
    hide_secrets([&mut holder.name, &mut holder.identity.id, &mut holder.source]);
    hide_secrets(holder.identity.qualifiers.values_mut());
    if let Some(client) = &mut holder.client {
        client.hide_secrets();
    }
    hide_secrets(&mut holder.database);
    keep_state_word(&mut holder.native_state);
    if let Some(session) = &mut holder.session {
        hide_secrets([&mut session.id, &mut session.generation]);
    }
    hide_secrets(&mut holder.unresolved_session_id);
    hide_secrets(holder.transaction.as_mut().and_then(|tx| tx.native_id.as_mut()));
    if let Some(identity) = holder.query.as_mut().and_then(|query| query.identity.as_mut()) {
        hide_secrets([&mut identity.query_id]);
        hide_secrets(identity.qualifiers.values_mut());
    }
    for horizon in &mut holder.horizons {
        hide_secrets([&mut horizon.native_name, &mut horizon.native_value]);
    }
}

impl ShareRead for RetentionSnapshot {
    const SOURCE: &'static str = RetentionCoverage::SOURCE;

    fn refusal() -> Message {
        message!("view.cleanup.invalid")
    }

    /// Refuse malformed reads on both sides of the projection. Native identity equality
    /// and the selected database must still describe the admitted cleanup population.
    fn share(mut self, database: &str) -> Result<Self> {
        if !self.is_valid() || !self.holders.iter().all(|holder| holder.fits_database_capture(database)) {
            return Err(CollectionStop::InvalidPage.error());
        }
        for holder in &mut self.holders {
            redact_holder(holder);
        }
        hide_secrets(self.sources.iter_mut().map(|source| &mut source.source));
        hide_secrets(&mut self.coverage.native_sources);
        self.is_valid().then_some(self).ok_or_else(|| CollectionStop::InvalidPage.error())
    }
}
