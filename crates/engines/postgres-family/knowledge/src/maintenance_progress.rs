//! Same native progress envelope for both wire family members.

use crate::maintenance_command::MaintenanceCommand;
use culprit_model::{ActivityKey, NativeIdentity, Result, plan::digest, time::canonical_time};
use culprit_model::{StateSourceCoverage, ids::valid_evidence_key};
use culprit_protocol::{CollectionStop, MAX_FOCUSED_REQUEST_OBSERVATIONS, NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_MAINTENANCE_PROGRESS_PHASE_BYTES: usize = 512;

#[allow(clippy::too_many_arguments)]
pub fn valid_maintenance_envelope(
    observed_at: &str,
    actor: &ActivityKey,
    statement: Option<&NativeIdentity>,
    database_oid: &str,
    relation_oid: &str,
    index_oid: Option<&str>,
    has_index_reference: bool,
    phase: &str,
) -> bool {
    valid_time(observed_at)
        && actor.is_valid()
        && actor.request.is_some()
        && statement.is_none_or(NativeIdentity::is_valid)
        && oid(database_oid)
        && database_oid != "0"
        && oid(relation_oid)
        && index_oid.is_none_or(oid)
        && (index_oid.is_some() == has_index_reference)
        && !phase.is_empty()
        && phase.len() <= MAX_MAINTENANCE_PROGRESS_PHASE_BYTES
        && !phase.chars().any(char::is_control)
}

pub fn maintenance_key(
    valid: bool,
    actor: &ActivityKey,
    database_oid: &str,
    relation_oid: &str,
    index_oid: &Option<String>,
    command: MaintenanceCommand,
    kind: &'static str,
) -> Result<String> {
    if !valid {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    serde_json::to_vec(&(actor, database_oid, relation_oid, index_oid, command, kind))
        .map(|bytes| digest(&bytes))
        .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
}

pub fn maintenance_relation_reference(relation_oid: &str, database_oid: &str) -> Option<NativeIdentity> {
    (relation_oid != "0").then(|| NativeIdentity::new(relation_oid).qualified("database_oid", database_oid))
}

pub fn maintenance_index_reference(index_oid: Option<&str>, database_oid: &str) -> Option<NativeIdentity> {
    index_oid.filter(|oid| *oid != "0").map(|oid| NativeIdentity::new(oid).qualified("database_oid", database_oid))
}

pub fn valid_time(value: &str) -> bool {
    value.len() <= 64 && canonical_time(value).is_ok()
}

pub fn canonical_counter(value: &str) -> bool {
    culprit_model::Counter::parse(value).is_ok()
}

pub fn oid(value: &str) -> bool {
    canonical_counter(value) && value.parse::<u32>().is_ok()
}

/// Authenticating a collection header and matching the exact original request use the host's receipts.
pub trait ProgressCapture<Row> {
    fn accepts_header(&self, context: &NativeReadContext, coverage: &StateSourceCoverage) -> bool;
    fn accepts_point(&self, context: &NativeReadContext, source: &str, row: &Row) -> bool;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceProgressSnapshot<Focus, Row> {
    pub source: String,
    pub context: NativeReadContext,
    pub coverage: StateSourceCoverage,
    pub result: Focus,
    pub observations: Vec<Row>,
}

impl<Focus: ProgressCapture<Row>, Row> MaintenanceProgressSnapshot<Focus, Row> {
    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    /// The original membership rules survive a partial warehouse readback.
    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        valid_evidence_key(&self.source)
            && self.coverage.source == self.source
            && self.observations.len() <= self.coverage.records as usize
            && (!read_complete || self.coverage.records as usize == self.observations.len())
            && self.observations.len() <= MAX_FOCUSED_REQUEST_OBSERVATIONS
            && (self.context.has_qualified_local_owner() || !self.coverage.complete_scope)
            && self.result.accepts_header(&self.context, &self.coverage)
            && self.observations.iter().all(|row| self.result.accepts_point(&self.context, &self.source, row))
    }
}
