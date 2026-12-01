//! SQLite snapshot observation sharing redaction.

use super::{FactShareDisposition, redact_reference};
use crate::facts::SqliteFact;

pub(crate) fn redact_for_sharing(fact: &mut SqliteFact) -> FactShareDisposition {
    let SqliteFact::FileHealth(health) = fact;
    if let Some(reference) = health.before.as_mut().and_then(|b| b.reference.as_mut()) {
        redact_reference(reference);
    }
    FactShareDisposition::Keep
}
