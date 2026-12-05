//! Every built-in check, one directory per area and one file per check. A check looks for one kind of problem in two
//! steps, both pure functions of the snapshot: it decides what the evidence supports, as typed cases with no prose, then
//! words each case as a finding from the language catalogs. It has a description (`<name>_info()`), is declared as a
//! [`culprit_core::Diagnosis`] with [`check!`], and is listed in its area's `CHECKS`. Checks never touch a connection,
//! and each follows the evidence rules in `crate::support` (docs/ARCHITECTURE.md lists them).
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

use crate::Check;

/// Declares a check as a type, listed in its area's `CHECKS`.
///
/// `check!(HeavyQueryCheck: heavy_query_info, decide = cases, render = finding, case<'s> = Case<'s>, evidence = &[..])`
/// makes `HeavyQueryCheck` a [`culprit_core::Diagnosis`]: `cases(&Snapshot) -> Vec<Case>` establishes what the
/// evidence supports, with no prose, and `finding(&Snapshot, Case) -> Finding` words one case. That is the shape every
/// check has (see CLAUDE.md, "decide before you word"); a `Diagnosis` is a `culprit_core::Check`, the same thing an
/// embedding application plugs in.
macro_rules! check {
    ($ty:ident: $info:ident, kit = $run:path, evidence = $requirements:expr $(,)?) => {
        pub(crate) struct $ty;

        impl crate::analysis::checks::KitCheck for $ty {
            fn info_in(&self, engines: crate::CheckEngines<'_>) -> crate::CheckInfo {
                engines.restrict($info(engines))
            }

            fn evidence_in(
                &self, snapshot: &crate::SnapshotDraft, engine: crate::EngineAccess,
            ) -> crate::CheckEvidence {
                crate::analysis::evidence::assess_in($requirements, snapshot, engine)
            }

            fn run(
                &self, source: crate::ResolvedSnapshot<'_>, scan: &culprit_check_kit::Scan<'_>,
            ) -> crate::Result<Vec<crate::Finding>> {
                $run(source, scan)
            }
        }
    };
    ($ty:ident: $info:ident $(, select = $select:ident)?, decide = $decide:path $(, policy = $policy:ident)?, render = $render:path, case<$l:lifetime> = $case:ty $(, evidence = $requirements:expr)? $(,)?) => {
        #[doc = concat!("The `", stringify!($info), "` check, as a `culprit_core::Diagnosis`.")]
        pub struct $ty;

        impl crate::Diagnosis for $ty {
            type Case<$l> = $case;

            fn info_in(&self, engines: crate::CheckEngines<'_>) -> crate::CheckInfo {
                engines.restrict(check!(@info $info, engines $(, $select)?))
            }

            fn decide_in<$l>(
                &self, snapshot: &$l crate::SnapshotDraft, engine: crate::EngineAccess, plans: crate::CheckPlans<'_>,
            ) -> Vec<Self::Case<$l>> {
                check!(@decide $decide, snapshot, engine, plans $(, $policy)?)
            }

            fn render<$l>(&self, snapshot: &$l crate::SnapshotDraft, case: Self::Case<$l>) -> crate::Finding {
                $render(snapshot, case)
            }

            fn evidence_in(
                &self, snapshot: &crate::SnapshotDraft, engine: crate::EngineAccess,
            ) -> crate::CheckEvidence {
                crate::analysis::evidence::assess_in(check!(@requirements $($requirements)?), snapshot, engine)
            }
        }
    };
    (@info $info:ident, $engines:ident, roster) => { $info($engines) };
    (@info $info:ident, $engines:ident) => { $info() };
    (@decide $decide:path, $snapshot:ident, $engine:ident, $plans:ident, plans) => { $decide($snapshot, $engine, $plans) };
    (@decide $decide:path, $snapshot:ident, $engine:ident, $plans:ident, admitted) => {
        { let _ = $plans; $decide($snapshot, $engine) }
    };
    (@decide $decide:path, $snapshot:ident, $engine:ident, $plans:ident) => {
        { let _ = ($engine, $plans); $decide($snapshot) }
    };
    (@requirements) => {
        &[]
    };
    (@requirements $requirements:expr) => {
        $requirements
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
    fn info_in(&self, engines: crate::CheckEngines<'_>) -> crate::CheckInfo;
    fn evidence_in(&self, snapshot: &crate::SnapshotDraft, engine: crate::EngineAccess) -> crate::CheckEvidence;
    fn run(
        &self,
        source: crate::ResolvedSnapshot<'_>,
        scan: &culprit_check_kit::Scan<'_>,
    ) -> crate::Result<Vec<crate::Finding>>;
}

pub(crate) fn findings_from_diagnosis(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
    check: &dyn culprit_check_kit::Check,
) -> crate::Result<Vec<crate::Finding>> {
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

#[derive(Clone, Copy)]
pub(crate) enum BuiltinCheck {
    Legacy(&'static dyn Check),
    Kit(&'static dyn KitCheck),
}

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
    .into_iter()
    .flatten()
    .copied()
    .collect()
}

/// Reuse the shipped ordering for portable diagnoses. Plug-ins with new IDs follow the built-ins.
pub(crate) fn ordered_portable<'a>(
    roster: &crate::Roster,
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
