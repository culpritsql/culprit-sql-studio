//! Bind SQL Server read-statement candidates to the owner's configuration diagnosis.

use culprit_check_kit::{Check as PortableCheck, CheckDecl, Scan};
use culprit_model::finding::Finding;
use culprit_mssql::config_check::{CandidateRead, MssqlConfigInput};

use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::config::kit::Bound;
use crate::analysis::support::{indexed_app_queries, query_handle};
use culprit_checks::lock_time::row_versioning_candidate;
use culprit_model::engine_access::EngineAccess;

pub struct MssqlConfigDiagnosis(culprit_mssql::config_check::MssqlConfigDiagnosis);

impl MssqlConfigDiagnosis {
    pub fn from_snapshot(
        snapshot: &Snapshot,
        access: EngineAccess,
        plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> culprit_model::Result<Self> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(culprit_portable_roster::engine_ids::MSSQL)?;
        let candidates = indexed_app_queries(snapshot, access.profile())
            .filter(|(_, query)| row_versioning_candidate(query, access.resolved(), plans))
            .map(|(query_index, query)| CandidateRead {
                query_index,
                handle: query_handle(query),
                lock_wait_ms: query.observed_wait_ms(culprit_model::waits::WaitClass::Lock),
                lock_measured: query.measured_wait_ms(culprit_model::waits::WaitClass::Lock).is_some(),
            })
            .collect();
        let bound = Bound::from_snapshot(
            snapshot,
            MssqlConfigInput { candidates, workload_complete: snapshot.workload_absence_problem().is_none() },
        )?
        .into_contribution();
        Ok(Self(culprit_mssql::config_check::MssqlConfigDiagnosis::bind(bound)))
    }
}

impl PortableCheck for MssqlConfigDiagnosis {
    fn declaration(&self) -> &CheckDecl {
        self.0.declaration()
    }

    fn run(&self, scan: &Scan<'_>) -> culprit_model::Result<Vec<Finding>> {
        self.0.run(scan)
    }
}

#[cfg(test)]
pub(crate) fn check(snapshot: &Snapshot) -> Vec<crate::Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let source = crate::ResolvedSnapshot::open(snapshot, &roster, owner).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = inputs.contributions(&culprit_check_kit::Contributions::default()).unwrap();
    crate::analysis::checks::config::run(source, &inputs.scan(&contributions).unwrap()).unwrap()
}
