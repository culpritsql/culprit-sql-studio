//! What somebody would have to change. It doesn't depend on the check, the hour or the session that found it.
use crate::{Digest, Result, request_code::CodeIdentity, workload::family::StatementId};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum CauseSubject {
    /// The database or the shared resource as a whole.
    Database,
    Statement {
        id: StatementId,
    },
    /// A procedure or the text of a batch of which only the server's own number is known.
    Code {
        id: CodeIdentity,
    },
    /// What one login and one program send again and again. Only a part of what it runs is known, so the digest stands for
    /// all three.
    Request {
        id: Digest,
    },
    /// A table or a procedure. `part` names an index or a constraint of the table.
    Object {
        schema: String,
        name: String,
        part: Option<String>,
    },
    /// What sessions wait for, such as a page or a lock, as its source names it.
    Shared {
        resource: String,
    },
    /// What can become full. `of` names the file, the sequence or the tier.
    Limit {
        limit: String,
        of: Option<String>,
    },
    Setting {
        name: String,
    },
    Application {
        name: String,
    },
    /// The server's own code. Its message isn't here, because a message can have values from a table.
    Error {
        code: String,
        statement: Option<StatementId>,
    },
}

impl CauseSubject {
    pub fn statement(&self) -> Option<&StatementId> {
        if let Self::Statement { id } = self { Some(id) } else { None }
    }

    pub fn is_valid(&self) -> bool {
        let named = |names: &[&str]| names.iter().all(|name| !name.is_empty());
        match self {
            Self::Database | Self::Statement { .. } | Self::Request { .. } => true,
            Self::Code { id } => id.is_valid(),
            Self::Object { schema, name, part } => named(&[schema, name, part.as_deref().unwrap_or("-")]),
            Self::Shared { resource } => named(&[resource]),
            Self::Limit { limit, of } => named(&[limit, of.as_deref().unwrap_or("-")]),
            Self::Setting { name } | Self::Application { name } => named(&[name]),
            Self::Error { code, .. } => named(&[code]),
        }
    }
}

/// Names a subject in the place that it belongs to. Several databases that wait for one shared page have the same ID for
/// it, because the page belongs to what they share.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, crate::EngineOwners)]
#[serde(transparent)]
#[engine_owners(api = crate)]
pub struct SubjectId(Digest);

impl SubjectId {
    /// `scope` is the telemetry ID of the database or the shared resource that the subject belongs to.
    pub fn of(scope: &str, subject: &CauseSubject) -> Result<Self> {
        Digest::json(&("cause-subject-1", scope, subject))
            .map(Self)
            .map_err(|_| crate::Error::internal(crate::t!("collection.invalid_source")))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[cfg(test)]
mod tests;
