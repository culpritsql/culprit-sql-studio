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
    ($ty:ident: $declaration:path, kit = $run:path $(, observes = $predicate:path)? $(,)?) => {
        pub(crate) struct $ty;

        impl crate::analysis::checks::KitCheck for $ty {
            fn declaration(&self) -> &'static culprit_check_kit::CheckDecl {
                &$declaration
            }

            $(
                fn observation(&self) -> Option<fn(&crate::SnapshotDraft) -> bool> {
                    Some($predicate)
                }
            )?

            fn diagnose(
                &self,
                context: &crate::analysis::checks::context::CheckContext<'_>,
            ) -> culprit_model::error::Result<Vec<crate::Finding>> {
                $run(context)
            }
        }
    };
}

mod clickhouse;
pub(crate) mod config;
pub(crate) mod context;
pub(crate) mod deadlocks;
pub(crate) mod index_health;
pub(crate) mod indexes;
pub(crate) mod maintenance;
#[cfg(test)]
mod missing_evidence;
pub(crate) mod mssql;
pub(crate) mod mysql;
pub(crate) mod postgres;
pub(crate) mod posture;
pub(crate) mod pressure;
pub(crate) mod queries;
pub(crate) mod signals;
mod sqlite;
pub mod tuning;
#[cfg(test)]
mod unknown_values;
pub(crate) mod yugabyte;

pub(crate) trait KitCheck: Send + Sync {
    fn declaration(&self) -> &'static culprit_check_kit::CheckDecl;

    /// The check as the shipped engines run it.
    #[cfg(test)]
    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        self.declaration().info(engines.roster().engines(), crate::engines::builtin_analysis_policies())
    }

    fn observation(&self) -> Option<fn(&crate::SnapshotDraft) -> bool> {
        None
    }

    fn evidence_in(
        &self,
        snapshot: &crate::SnapshotDraft,
        engine: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::check_evidence::CheckEvidence {
        crate::analysis::evidence::assess_registered(
            self.declaration().requires,
            snapshot,
            engine,
            self.observation().map(|present| present(snapshot)),
        )
    }

    fn diagnose(&self, context: &context::CheckContext<'_>) -> culprit_model::error::Result<Vec<crate::Finding>>;
}

#[cfg(test)]
pub(crate) fn test_kit_run(check: &dyn KitCheck, snapshot: &crate::SnapshotDraft) -> Vec<crate::Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = super::portable::ScanInputs::new(source).unwrap();
    let supplied = culprit_check_kit::Contributions::default();
    let scan = inputs.scan(&supplied).unwrap();
    check.diagnose(&context::CheckContext::new(source, &scan).unwrap()).unwrap()
}

pub(crate) type BuiltinCheck = &'static dyn KitCheck;

/// Every area's checks, in the order they run.
pub(crate) fn builtins() -> impl Iterator<Item = BuiltinCheck> {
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
    .into_iter()
    .flatten()
    .copied()
}
