//! A request beside another observation, as a local answer shows it.
use super::{
    activity::mask_activity_key,
    statement::{code_json, statement_json},
};
use culprit_model::{
    EngineId,
    disclosure::SqlDisclosure,
    plan::{ActivityClient, DefinitionPayload},
    without_secrets,
};
use culprit_protocol::activity::{NativeSessionDetails, RequestPoint, RequestSession};
use serde_json::{Value, json};

/// This is one observed request's context, never an allocator, business service or source-code ownership claim.
/// A withheld statement stays absent even if the surrounding observation retains a native SQL payload.
pub fn participant_for<N: RequestSession, L>(
    row: &RequestPoint<N, L>,
    observed_at: &str,
    qualified_statement: Option<&DefinitionPayload>,
    engine: &EngineId,
) -> Value {
    participant_for_with(row, observed_at, qualified_statement, engine, None)
}

pub fn participant_for_with<N: RequestSession, L>(
    row: &RequestPoint<N, L>,
    observed_at: &str,
    qualified_statement: Option<&DefinitionPayload>,
    engine: &EngineId,
    policy: Option<SqlDisclosure>,
) -> Value {
    participant_with_authority(
        row,
        observed_at,
        qualified_statement,
        row.has_session_generation_authority_for_engine(engine),
        policy,
    )
}

/// `session_authority` says whether the row's key names one session and not another with the same number.
pub fn participant_with_authority<N: NativeSessionDetails, L>(
    row: &RequestPoint<N, L>,
    observed_at: &str,
    qualified_statement: Option<&DefinitionPayload>,
    session_authority: bool,
    policy: Option<SqlDisclosure>,
) -> Value {
    let statement = qualified_statement
        .filter(|_| row.key.request.is_some() && session_authority)
        .map(|payload| statement_json(payload, policy));
    let code = row.code.as_ref().filter(|_| session_authority).map(|code| code_json(code, policy));
    // A stored record keeps the name as it was, and a password is shown to nobody.
    let client = row.client.as_ref().map(ActivityClient::shown);
    let mut value = match policy.is_some_and(|policy| !policy.allows_original()) {
        true => json!({
            "actor": mask_activity_key(&row.key),
            "observed_at": observed_at,
            "scope": row.scope,
            "state": row.state,
            "command": row.command,
            "client": client,
            "database": row.database.as_deref().map(|db| without_secrets(db).into_owned()),
            "idle": row.idle,
            "session_generation_disqualified": !session_authority,
            "statement": statement,
            "code": code,
        }),
        false => json!({
            "actor":row.key, "observed_at":observed_at, "scope":row.scope,
            "state":row.state, "command":row.command, "client":client,"database":row.database,
            "idle":row.idle,"session_generation_disqualified":!session_authority,
            "statement":statement,
            "code":code,
        }),
    };
    if let Some(previous) = row.previous.as_ref().filter(|_| session_authority) {
        let statement = previous.text().map(|text| statement_json(text, policy));
        value["previous"] = json!({"context": previous.context(), "statement": statement});
    }
    value
}
