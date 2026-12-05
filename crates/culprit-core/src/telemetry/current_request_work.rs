//! One native request's work retains event identity, scope and stage parentage, not spill time or a root cause.
use super::*;
use crate::EngineId;

mod mssql;
mod mysql;
mod native;
pub use mssql::*;
pub use mysql::*;
mod postgres;
pub use native::CurrentRequestWorkProfile;
pub use postgres::{PostgresCopyCommand, PostgresCopyIo, PostgresCopyProgress, PostgresCopyWorkObservation};

pub const MAX_CURRENT_REQUEST_WORK_SQL_BYTES: usize = 16 * 1024;

pub(super) fn valid_request_work_envelope(
    observed_at: &str,
    actor: &ActivityKey,
    database: &str,
    scope: ActivityScopeBasis,
    statement_identity: &NativeIdentity,
    statement: &DefinitionPayload,
    profile: CurrentRequestWorkProfile,
) -> bool {
    observed_at.len() <= 64
        && canonical_time(observed_at).is_ok()
        && actor.is_valid()
        && !database.is_empty()
        && database.len() <= 1024
        && !database.chars().any(char::is_control)
        && matches!(scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase)
        && profile.matches_identity(actor, scope, statement_identity)
        && statement.is_valid()
        && match statement {
            DefinitionPayload::Available { text, .. } => text.len() <= MAX_CURRENT_REQUEST_WORK_SQL_BYTES,
            DefinitionPayload::Unavailable { .. } => true,
        }
}

pub(super) fn request_work_key(
    valid: bool,
    actor: &ActivityKey,
    statement_identity: &NativeIdentity,
    database: &str,
    scope: ActivityScopeBasis,
) -> Result<String> {
    if !valid {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    serde_json::to_vec(&(actor, statement_identity, database, scope))
        .map(|value| digest(&value))
        .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
}

pub(crate) fn request_work_fits_source(
    expected_profile: CurrentRequestWorkProfile,
    source: &CollectionDescription,
    matches_result: impl FnOnce(&NativeReadContext, &FocusedRequestResult) -> bool,
) -> bool {
    let Some((profile, snapshot, result)) = source.observation.current_request_work_result() else {
        return false;
    };
    expected_profile == profile
        && result.is_valid_source(source, snapshot)
        && matches_result(&result.read_context(source, snapshot), result)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn request_work_matches_result(
    valid: bool,
    engine: EngineId,
    database: &str,
    actor: &ActivityKey,
    statement_identity: &NativeIdentity,
    observed_at: &str,
    context: &NativeReadContext,
    result: &FocusedRequestResult,
) -> bool {
    valid
        && context.target.engine() == engine
        && context.target.database().is_some_and(|db| db.database == database)
        && result.matches_point(context, actor, Some(statement_identity), observed_at)
}

pub(super) fn redact_request_statement(statement: &mut DefinitionPayload, grammar: &crate::dialect::GrammarProfile) {
    if let DefinitionPayload::Available { text, .. } = statement {
        *statement = DefinitionPayload::sql_with_grammar(text, grammar);
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CurrentRequestWorkSnapshot {
    pub profile: CurrentRequestWorkProfile,
    pub source: String,
    pub context: NativeReadContext,
    pub coverage: StateSourceCoverage,
    pub result: FocusedRequestResult,
    pub observations: Vec<crate::Observation>,
}

impl CurrentRequestWorkSnapshot {
    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        let header = StateSnapshotDescription {
            dataset: SnapshotDataset::CurrentRequestWork,
            observed_from: self.context.observed_from.clone(),
            observed_until: self.context.observed_until.clone(),
            records: self.coverage.records,
            sources: vec![self.coverage.clone()],
        };
        valid_key(&self.source)
            && self.profile.accepts_source(&self.source)
            && self.context.target.engine() == self.profile.engine()
            && self.result.focus.as_deref().is_none_or(|focus| self.profile.accepts_focus(focus))
            && self.result.is_valid_header(&header)
            && self.result.is_valid_for(&self.context)
            && self.coverage.source == self.source
            && self.observations.len() <= self.coverage.records as usize
            && (!read_complete || self.coverage.records as usize == self.observations.len())
            && self.observations.len() <= MAX_FOCUSED_REQUEST_OBSERVATIONS
            && focused_request_coverage_fits_context(&self.context, &self.coverage)
            && self.observations.iter().all(|row| {
                row.is_valid()
                    && row.source == self.source
                    && row.scope == crate::MeasurementScope::Database
                    && row.body.engine_fact().is_some_and(|fact| {
                        fact.matches_current_request_work_snapshot(self.profile, &self.context, &self.result)
                    })
            })
    }
}

#[cfg(test)]
pub(in crate::telemetry) mod tests;
