//! Native optimizer advice is a point observation with unknown counter continuity and optional query associations.
use crate::reads::{ReadRow, Shared, Texts};
use culprit_model::{Counter, MeasurementScope, Result, catalog::MissingIndex, plan::digest, time::valid_reset};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlMissingIndexSnapshot {
    pub table: MssqlObjectIdentity,
    pub schema: String,
    pub table_name: String,
    pub index_handle: u32,
    pub group_handle: u32,
    pub equality: Vec<String>,
    pub inequality: Vec<String>,
    pub include: Vec<String>,
    pub seeks: Counter,
    pub scans: Counter,
    /// Optimizer cost units, not measured CPU time or duration.
    pub average_query_cost: f64,
    pub estimated_impact_percent: f64,
    pub last_seek_without_offset: Option<String>,
    pub last_scan_without_offset: Option<String>,
    /// The later of the two, in UTC as the server worked it out.
    pub last_used: Option<String>,
    pub reset: culprit_model::ResetMarker,
    /// None means associations were unavailable. An empty list is a completed native association read.
    pub query_hashes: Option<Vec<String>>,
}
impl ReadRow for MssqlMissingIndexSnapshot {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.table, self.index_handle, self.group_handle))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    fn is_valid(&self) -> bool {
        self.table.is_valid()
            && [&self.schema, &self.table_name].into_iter().all(|value| !value.is_empty() && value.len() <= 2048)
            && [&self.equality, &self.inequality, &self.include]
                .into_iter()
                .all(|names| names.len() <= 1024 && names.iter().all(|name| !name.is_empty() && name.len() <= 2048))
            && (!self.equality.is_empty() || !self.inequality.is_empty())
            && self.average_query_cost.is_finite()
            && self.average_query_cost >= 0.0
            && self.estimated_impact_percent.is_finite()
            && (0.0..=100.0).contains(&self.estimated_impact_percent)
            && [&self.last_seek_without_offset, &self.last_scan_without_offset]
                .into_iter()
                .flatten()
                .all(|at| culprit_model::time::valid_local_time(at))
            && self.last_used.as_deref().is_none_or(|at| culprit_model::parse_utc_instant(at).is_ok())
            && valid_reset(&self.reset)
            && self.query_hashes.as_ref().is_none_or(|hashes| {
                hashes.len() <= 10_000
                    && hashes.iter().all(|hash| {
                        hash.strip_prefix("0x")
                            .is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
                    })
            })
    }
}

/// The request as a scan judges it.
impl From<MssqlMissingIndexSnapshot> for MissingIndex {
    fn from(request: MssqlMissingIndexSnapshot) -> Self {
        Self {
            seeks: request.seeks.get() as f64,
            scans: request.scans.get() as f64,
            schema: request.schema,
            table: request.table_name,
            equality: request.equality,
            inequality: request.inequality,
            include: request.include,
            avg_query_cost: request.average_query_cost,
            avg_impact_pct: request.estimated_impact_percent,
            last_used: request.last_used,
            query_hashes: request.query_hashes.unwrap_or_default(),
        }
    }
}
