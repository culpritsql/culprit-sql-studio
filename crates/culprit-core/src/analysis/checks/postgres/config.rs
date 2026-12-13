//! Bind PostgreSQL configuration evidence to the owner's configuration diagnosis.

use culprit_check_kit::{Check as PortableCheck, CheckDecl, Scan};
use culprit_model::finding::Finding;

use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::config::kit::Bound;
use culprit_model::engine_access::EngineAccess;

pub struct PostgresConfigDiagnosis(culprit_postgres_knowledge::checks::config::PostgresConfigDiagnosis);

impl PostgresConfigDiagnosis {
    pub fn from_snapshot(snapshot: &Snapshot, access: EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(culprit_portable_roster::engine_ids::POSTGRES)?;
        let bound = Bound::from_snapshot(snapshot, snapshot.postgres_configuration())?.into_contribution();
        Ok(Self(culprit_postgres_knowledge::checks::config::PostgresConfigDiagnosis::bind(bound)))
    }
}

impl PortableCheck for PostgresConfigDiagnosis {
    fn declaration(&self) -> &CheckDecl {
        self.0.declaration()
    }

    fn run(&self, scan: &Scan<'_>) -> culprit_model::Result<Vec<Finding>> {
        self.0.run(scan)
    }
}

/// The findings this file makes of `snapshot`.
#[cfg(test)]
pub(crate) fn check(snapshot: &Snapshot) -> Vec<crate::Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let source = crate::ResolvedSnapshot::open(snapshot, &roster, owner).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = inputs.contributions(&culprit_check_kit::Contributions::default()).unwrap();
    crate::analysis::checks::config::run(source, &inputs.scan(&contributions).unwrap()).unwrap()
}
