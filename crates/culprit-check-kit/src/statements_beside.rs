//! What other reads of the same database or server recorded about its statements, for a scan that names none itself.
use culprit_model::{EngineOwners, UtcInstant};

#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StatementsBeside {
    /// The name of the source, as a reader sees it.
    pub source: String,
    /// The time in which the statements ran. It ended before the rest of the scan was read.
    pub from: UtcInstant,
    pub until: UtcInstant,
    /// When the server started that counted the rest of the scan. `None` if it didn't say so.
    pub server_started_at: Option<UtcInstant>,
    pub statements: Vec<StatementBeside>,
}

#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StatementBeside {
    /// As the host finds it again.
    pub query: String,
    pub physical_reads: Option<f64>,
    pub log_bytes: Option<f64>,
}
