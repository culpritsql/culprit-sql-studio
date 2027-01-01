//! What every read with a capture of its own asks first, as its row in the table says it.
use super::native;
use crate::instance::{self, MetadataCatalogs};
use culprit_model::{ActivityKey, NativeActivityIdentity, Result};

/// The session in the statements of a row. A capture has another number there.
pub(super) const ACTOR_PID: u32 = 1;
pub(super) const DATABASE_OID: u32 = 1;

/// Every read names its server, before and after.
pub(super) fn context(version: u32) -> Result<Vec<String>> {
    Ok(vec![instance::metadata_sql(MetadataCatalogs::Activity), instance::instance_sql(version)?])
}

/// The native clocks are parameters. Changing the actual session must not change its installed policy.
pub(super) struct Selected {
    pub(super) statements: Vec<String>,
    pub(super) database: String,
    pub(super) actor: ActivityKey,
}

impl Selected {
    pub(super) fn on(version: u32) -> Result<Self> {
        let mut statements = context(version)?;
        statements.push(native::activity::actor_query(version, ACTOR_PID, ""));
        let session = NativeActivityIdentity { id: ACTOR_PID.to_string(), generation: "2000-01-01T00:00:00Z".into() };
        let request = NativeActivityIdentity { id: ACTOR_PID.to_string(), generation: "2000-01-01T00:00:01Z".into() };
        Ok(Self {
            statements,
            database: DATABASE_OID.to_string(),
            actor: ActivityKey { session, request: Some(request), transaction: None },
        })
    }
}
