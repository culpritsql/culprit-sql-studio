//! Registered diagnoses consume admitted scans and owner evidence. Check Kit decides, words and builds each finding;
//! Core binds native observations to the selected acquisition and keeps the shipped registration order.
//!
//! | Area | What it looks at |
//! |---|---|
//! | `queries/` | statements: their time, round trips, plan warnings, plan insights, regressions and plan changes, parameter sensitivity, spread, spills |
//! | `indexes/`, `index_health/` | indexes to add, unused, duplicate or overlapping ones, foreign keys, scans |
//! | `signals/` | beyond time: failures, storage, connections, locks, replication, table shape |
//! | `pressure/` | the server: memory, compiles, workers, cleanup, tier limits, checkpoints |
//! | `maintenance/` | statistics, heaps, dead rows, transaction ID age |
//! | `tuning/` | what the engine already recommends, and statements sent with literals |
//! | `config/` | settings, per engine |
//! | `deadlocks.rs`, `actual.rs` | deadlocks, and whether the engine keeps actual plans |

/// Bind one shipped check to its Kit diagnosis and its declared evidence gate.
macro_rules! check {
    ($ty:ident: $info:ident, kit = $run:path, evidence = $requirements:expr $(,)?) => {
        pub(crate) struct $ty;

        impl crate::analysis::checks::KitCheck for $ty {
            fn info_in(&self, engines: crate::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
                engines.restrict($info(engines))
            }

            fn evidence_in(
                &self,
                snapshot: &crate::SnapshotDraft,
                engine: culprit_model::engine_access::EngineAccess,
            ) -> culprit_model::check_evidence::CheckEvidence {
                crate::analysis::evidence::assess_in($requirements, snapshot, engine)
            }

            fn run(
                &self,
                source: crate::ResolvedSnapshot<'_>,
                scan: &culprit_check_kit::Scan<'_>,
            ) -> culprit_model::error::Result<Vec<crate::Finding>> {
                $run(source, scan)
            }
        }
    };
}

pub(crate) mod config;
pub(crate) mod deadlocks;
pub(crate) mod identities;
pub(crate) mod index_health;
pub(crate) mod indexes;
pub(crate) mod maintenance;
pub(crate) mod mssql;
pub(crate) mod mysql;
pub(crate) mod postgres;
pub(crate) mod posture;
pub(crate) mod pressure;
pub(crate) mod queries;
pub(crate) mod signals;
pub mod tuning;
pub(crate) mod yugabyte;

pub(crate) trait KitCheck: Send + Sync {
    fn info_in(&self, engines: crate::CheckEngines<'_>) -> culprit_model::finding::CheckInfo;
    fn evidence_in(
        &self,
        snapshot: &crate::SnapshotDraft,
        engine: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::check_evidence::CheckEvidence;
    fn run(
        &self,
        source: crate::ResolvedSnapshot<'_>,
        scan: &culprit_check_kit::Scan<'_>,
    ) -> culprit_model::error::Result<Vec<crate::Finding>>;
}

pub(crate) fn findings_from_diagnosis(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
    check: &dyn culprit_check_kit::Check,
) -> culprit_model::error::Result<Vec<crate::Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[check])?.into_iter().map(crate::Finding::from).collect())
}

#[cfg(test)]
pub(crate) fn test_kit_run(check: &dyn KitCheck, snapshot: &crate::SnapshotDraft) -> Vec<crate::Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = super::portable::ScanInputs::new(source).unwrap();
    let supplied = culprit_check_kit::Contributions::default();
    let scan = inputs.scan(&supplied).unwrap();
    check.run(source, &scan).unwrap()
}

pub(crate) type BuiltinCheck = &'static dyn KitCheck;

/// Every area's checks, in the order they run.
pub(crate) fn builtins() -> Vec<BuiltinCheck> {
    [
        indexes::CHECKS,
        index_health::CHECKS,
        tuning::CHECKS,
        queries::CHECKS,
        maintenance::CHECKS,
        config::CHECKS,
        posture::CHECKS,
        deadlocks::CHECKS,
        pressure::CHECKS,
        signals::CHECKS,
        mssql::actual::CHECKS,
    ]
    .concat()
}

/// Reuse the shipped ordering for portable diagnoses. Plug-ins with new IDs follow the built-ins.
pub(crate) fn ordered_portable<'a>(
    roster: &culprit_model::Roster,
    candidates: impl IntoIterator<Item = &'a dyn culprit_check_kit::Check>,
) -> Vec<&'a dyn culprit_check_kit::Check> {
    let engines = crate::CheckEngines::Admitted(roster);
    let mut pending = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for check in candidates {
        if seen.insert(check.declaration().id.clone()) {
            pending.push(check);
        }
    }
    let mut ordered = Vec::with_capacity(pending.len());
    for check in crate::analysis::all() {
        let id = check.info_in(engines).id;
        if let Some(position) = pending.iter().position(|candidate| candidate.declaration().id == id) {
            ordered.push(pending.remove(position));
        }
    }
    ordered.extend(pending);
    ordered
}
