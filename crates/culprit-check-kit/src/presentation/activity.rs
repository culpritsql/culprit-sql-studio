//! A session and its request as their engine names them, without a password that somebody wrote into a name.
use culprit_model::{ActivityKey, NativeActivityIdentity, hide_secrets, without_secrets};

pub fn mask_activity_identity(identity: &NativeActivityIdentity) -> NativeActivityIdentity {
    let mut shown = identity.clone();
    hide_secrets([&mut shown.id, &mut shown.generation]);
    shown
}

/// The session, request and transaction as their engine names them. A caller of ClickHouse can choose a request's ID.
pub fn mask_activity_key(key: &ActivityKey) -> ActivityKey {
    ActivityKey {
        session: mask_activity_identity(&key.session),
        request: key.request.as_ref().map(mask_activity_identity),
        transaction: key.transaction.as_deref().map(|id| without_secrets(id).into_owned()),
    }
}
