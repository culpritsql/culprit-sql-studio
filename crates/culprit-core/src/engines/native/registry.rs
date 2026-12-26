//! Native composition is independent of the profiles admitted for a particular request.
//! A known source claim can invalidate a foreign observation. It can never install an owner.

use super::NativeEngineSpec;
use crate::engines::{clickhouse, mssql, mysql, postgres, sqlite, yugabyte};
use culprit_check_kit::engine_policy::AnalysisPolicies;
use culprit_check_kit::own_policies::OwnEngine;
use culprit_model::{EngineId, RosterBuildError};
use std::sync::OnceLock;

#[derive(Clone, Copy)]
pub(in crate::engines) struct Registration {
    pub(super) spec: &'static dyn NativeEngineSpec,
    pub(in crate::engines) own: &'static OwnEngine,
}

impl Registration {
    pub(in crate::engines) fn id(&self) -> &'static EngineId {
        self.own.id()
    }
}

/// An engine whose answers still need Core's own types.
#[derive(Clone, Copy)]
struct Implementation {
    engine: &'static EngineId,
    spec: &'static dyn NativeEngineSpec,
}

static SPECS: &[Implementation] = &[
    Implementation { engine: &culprit_mssql::ID, spec: &mssql::Mssql },
    Implementation { engine: &culprit_postgres_knowledge::ID, spec: &postgres::Postgres },
    Implementation { engine: &culprit_yugabyte_knowledge::ID, spec: &yugabyte::Yugabyte },
    Implementation { engine: &culprit_mysql_knowledge::ID, spec: &mysql::Mysql },
    Implementation { engine: &culprit_sqlite_knowledge::ID, spec: &sqlite::Sqlite },
    Implementation { engine: &culprit_clickhouse_knowledge::ID, spec: &clickhouse::ClickHouse },
];

pub(in crate::engines) struct Registry {
    entries: Vec<Registration>,
    pub(super) policies: AnalysisPolicies,
}

pub(in crate::engines) fn builtin() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let engines = culprit_knowledge_roster::ENGINES.iter().copied();
        Registry::new(engines, SPECS).expect("native engine registrations must have unique IDs")
    })
}

impl Registry {
    fn new(
        engines: impl Iterator<Item = &'static OwnEngine>,
        specs: &[Implementation],
    ) -> Result<Self, RosterBuildError> {
        let spec_of = |id: &EngineId| specs.iter().find(|one| one.engine == id).map(|one| one.spec);
        let entries: Vec<_> =
            engines.map(|own| Registration { spec: spec_of(own.id()).unwrap_or(&super::Portable), own }).collect();
        let policies = AnalysisPolicies::new(entries.iter().map(|entry| entry.own.analysis))?;
        Ok(Self { entries, policies })
    }

    pub(in crate::engines) fn entries(&self) -> impl Iterator<Item = &Registration> {
        self.entries.iter()
    }

    pub(in crate::engines) fn find(&self, id: &EngineId) -> Option<&Registration> {
        self.entries().find(|entry| entry.id() == id)
    }

    /// A typed wire owner can select its validator without resolving an unrelated portable profile.
    pub(super) fn select<T>(&self, id: &EngineId, select: impl FnOnce(&'static dyn NativeEngineSpec) -> T) -> T {
        select(self.find(id).map_or(&super::Portable, |owner| owner.spec))
    }

    /// Absence permits generic validation. An ambiguous native claim must fail closed.
    pub(in crate::engines) fn claimant(
        &self,
        claims: impl Fn(&Registration) -> bool,
    ) -> culprit_model::OwnerWalkResult<Option<&Registration>> {
        let mut candidates = self.entries().filter(|entry| claims(entry));
        let first = candidates.next();
        if candidates.next().is_some() { Err(culprit_model::OwnerWalkError::InvalidContext) } else { Ok(first) }
    }
}

#[cfg(test)]
mod tests;
