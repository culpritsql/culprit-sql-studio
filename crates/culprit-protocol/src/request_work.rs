//! Portable capture framing shared by native request-work points.
use crate::CollectionStop;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity, Result,
    plan::{DefinitionPayload, digest},
    time::canonical_time,
};

pub const MAX_CURRENT_REQUEST_WORK_SQL_BYTES: usize = 16 * 1024;

pub fn valid_request_work_fields(
    observed_at: &str,
    actor: &ActivityKey,
    database: &str,
    scope: ActivityScopeBasis,
    statement: &DefinitionPayload,
) -> bool {
    observed_at.len() <= 64
        && canonical_time(observed_at).is_ok()
        && actor.is_valid()
        && !database.is_empty()
        && database.len() <= 1024
        && !database.chars().any(char::is_control)
        && matches!(scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase)
        && statement.is_valid()
        && match statement {
            DefinitionPayload::Available { text, .. } => text.len() <= MAX_CURRENT_REQUEST_WORK_SQL_BYTES,
            DefinitionPayload::Unavailable { .. } => true,
        }
}

pub fn request_work_key(
    valid: bool,
    actor: &ActivityKey,
    statement_identity: &NativeIdentity,
    database: &str,
    scope: ActivityScopeBasis,
) -> Result<String> {
    if !valid {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    serde_json::to_vec(&(actor, statement_identity, database, scope))
        .map(|value| digest(&value))
        .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
}

pub fn redact_request_statement(statement: &mut DefinitionPayload, grammar: &culprit_model::GrammarProfile) {
    if let DefinitionPayload::Available { text, .. } = statement {
        *statement = DefinitionPayload::sql_with_grammar(text, grammar);
    }
}
