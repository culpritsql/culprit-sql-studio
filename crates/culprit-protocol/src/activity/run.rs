//! What recognizes another run of the same work, so that the time of a request can be compared with earlier ones.
use super::RequestWork;
use culprit_model::request_code::CodeIdentity;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What a poll recorded of a request that runs.
#[derive(Clone, Copy, Debug)]
pub struct RunningRequest<'a> {
    pub work: RequestWork<'a>,
    pub query_hash: Option<&'a str>,
}

/// What the running time of a request belongs to. Another request with the same key does the same work.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum RunKey {
    /// The request runs only this statement. The server's statistics have it under the same hash.
    Statement { hash: String },
    /// Several statements one after the other: a procedure, or the text of a batch.
    Code { id: CodeIdentity },
}

impl RunKey {
    /// A server that knows no hash gives none, or one of zeros.
    pub fn of_statement(hash: Option<&str>) -> Option<Self> {
        let hash = hash.filter(|hash| hash.bytes().any(|digit| digit != b'0'))?;
        Some(Self::Statement { hash: hash.to_owned() })
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Statement { hash } => (1..=256).contains(&hash.len()),
            Self::Code { id } => id.is_valid(),
        }
    }
}
