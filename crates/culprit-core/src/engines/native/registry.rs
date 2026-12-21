//! Native composition is independent of the profiles admitted for a particular request.
//! A known source claim can invalidate a foreign observation. It can never install an owner.

use super::NativeEngineSpec;
use crate::engines::{clickhouse, mssql, mysql, postgres, sqlite, yugabyte};
use culprit_check_kit::engine_policy::{AnalysisPolicies, EngineAnalysisPolicyProvider};
use culprit_model::{EngineId, RosterBuildError};
use std::sync::OnceLock;

#[derive(Clone, Copy)]
pub(super) struct Registration {
    pub(super) spec: &'static dyn NativeEngineSpec,
    policy: &'static dyn EngineAnalysisPolicyProvider,
}

impl Registration {
    pub(super) fn id(&self) -> &'static EngineId {
        self.policy.engine_id()
    }
}

// Order is significant for optional contributions. Keep each owner and policy in one place.
static ENTRIES: &[Registration] = &[
    Registration { spec: &mssql::Mssql, policy: &mssql::ANALYSIS_POLICY },
    Registration { spec: &postgres::Postgres, policy: &postgres::ANALYSIS_POLICY },
    Registration { spec: &yugabyte::Yugabyte, policy: &yugabyte::ANALYSIS_POLICY },
    Registration { spec: &mysql::Mysql, policy: &mysql::ANALYSIS_POLICY },
    Registration { spec: &sqlite::Sqlite, policy: &sqlite::ANALYSIS_POLICY },
    Registration { spec: &clickhouse::ClickHouse, policy: &clickhouse::ANALYSIS_POLICY },
];

pub(super) struct Registry<'a> {
    entries: &'a [Registration],
    pub(super) policies: AnalysisPolicies,
}

pub(super) fn builtin() -> &'static Registry<'static> {
    static REGISTRY: OnceLock<Registry<'static>> = OnceLock::new();
    REGISTRY.get_or_init(|| Registry::new(ENTRIES).expect("native engine registrations must have unique IDs"))
}

impl<'a> Registry<'a> {
    fn new(entries: &'a [Registration]) -> Result<Self, RosterBuildError> {
        let policies = AnalysisPolicies::new(entries.iter().map(|entry| entry.policy))?;
        Ok(Self { entries, policies })
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = &'a Registration> {
        self.entries.iter()
    }

    pub(super) fn find(&self, id: &EngineId) -> Option<&'a Registration> {
        self.entries().find(|entry| entry.id() == id)
    }

    /// A typed wire owner can select its validator without resolving an unrelated portable profile.
    pub(super) fn select<T>(&self, id: &EngineId, select: impl FnOnce(&'static dyn NativeEngineSpec) -> T) -> T {
        select(self.find(id).map_or(&super::Portable, |owner| owner.spec))
    }

    /// Absence permits generic validation. An ambiguous native claim must fail closed.
    pub(super) fn claimant(
        &self,
        claims: impl Fn(&dyn NativeEngineSpec) -> bool,
    ) -> culprit_model::OwnerWalkResult<Option<&'a Registration>> {
        let mut candidates = self.entries().filter(|entry| claims(entry.spec));
        let first = candidates.next();
        if candidates.next().is_some() { Err(culprit_model::OwnerWalkError::InvalidContext) } else { Ok(first) }
    }
}

#[cfg(test)]
mod tests;
