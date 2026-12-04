//! The pure analysis edge for a replay, remote receipt, or embedded check.

use culprit_check_kit::{Check, Contributions, Scan};
use culprit_model::{Result, Roster, SnapshotBase, finding::Finding, roster::collect_claims};

/// The host authenticates the original, reconstructs the base, and attaches only proven contributions.
pub fn open_scan<'s>(roster: &Roster, base: &'s SnapshotBase, contributions: &'s Contributions) -> Result<Scan<'s>> {
    // Preflight both typed inputs before any roster lookup. Scan checks each contribution's exact origin.
    let claims = collect_claims(base)?;
    collect_claims(contributions)?;
    Scan::check_origins(base, contributions)?;
    let owner = roster.require(&base.fields().server.engine)?;
    culprit_model::roster::admit_claims(claims, |id| roster.resolve(id).map(drop))?;
    Scan::open(base, owner, contributions)
}

/// Use the admitted scan for all plug-ins in the caller's order. Each reply passes the same roster.
#[cfg(test)]
pub(crate) fn run(
    roster: &Roster,
    base: &SnapshotBase,
    contributions: &Contributions,
    checks: &[&dyn Check],
) -> Result<Vec<Finding>> {
    let scan = open_scan(roster, base, contributions)?;
    analyze(&scan, roster, checks)
}

/// Run the composition's ordered registry for a portable scan. The first registration of each ID owns its slot.
pub fn analyze(scan: &Scan<'_>, roster: &Roster, checks: &[&dyn Check]) -> Result<Vec<Finding>> {
    roster.admit_value(scan.base())?;
    let owner = roster.require(&scan.server().engine)?;
    if !std::ptr::eq(owner.spec(), scan.engine().spec()) {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let mut findings = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for check in checks {
        let declaration = check.declaration();
        if ids.insert(&declaration.id) && declaration.applies(owner) {
            let returned = check.run(scan)?;
            roster.admit_value(&returned)?;
            findings.extend(returned);
        }
    }
    Ok(findings)
}

/// Order portable and concrete findings with the same stable comparison, after refinement.
pub fn rank_findings<Facts>(findings: &mut [culprit_model::finding::Finding<Facts>]) {
    findings.sort_by(compare_findings);
}

pub(crate) fn compare_findings<Facts>(
    a: &culprit_model::finding::Finding<Facts>,
    b: &culprit_model::finding::Finding<Facts>,
) -> std::cmp::Ordering {
    a.actionability
        .cmp(&b.actionability)
        .then(a.inactive.cmp(&b.inactive))
        .then(b.severity.cmp(&a.severity))
        .then(b.impact.score.total_cmp(&a.impact.score))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use culprit_check_kit::CheckDecl;
    use culprit_model::{CheckId, finding::Category};

    use super::*;

    struct CountedCheck {
        declaration: CheckDecl,
        calls: AtomicUsize,
    }

    impl Check for CountedCheck {
        fn declaration(&self) -> &CheckDecl {
            &self.declaration
        }

        fn run(&self, _: &Scan<'_>) -> Result<Vec<Finding>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(Vec::new())
        }
    }

    #[test]
    fn only_the_first_registration_of_a_check_id_runs() {
        let wire: culprit_core::Snapshot =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
        let base = wire.base();
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&base.fields().server.engine)).unwrap();
        let contributions = Contributions::default();
        let scan = open_scan(&roster, base, &contributions).unwrap();
        let check = || CountedCheck {
            declaration: CheckDecl::new(CheckId::parse("test-replay").unwrap(), Category::Queries),
            calls: AtomicUsize::new(0),
        };
        let elected = check();
        let duplicate = check();
        analyze(&scan, &roster, &[&elected, &duplicate]).unwrap();
        assert_eq!(elected.calls.load(Ordering::Relaxed), 1);
        assert_eq!(duplicate.calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn replay_checks_run_only_after_the_supplied_roster_admits_the_snapshot() {
        let wire: culprit_core::Snapshot =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
        let base = wire.base();
        let owner = &base.fields().server.engine;
        let admitted = culprit_portable_roster::builtin_subset(std::slice::from_ref(owner)).unwrap();
        let excluded = Roster::new([], &[]).unwrap();
        let contributions = Contributions::default();
        let check = CountedCheck {
            declaration: CheckDecl::new(CheckId::parse("test-replay").unwrap(), Category::Queries),
            calls: AtomicUsize::new(0),
        };

        assert!(run(&excluded, base, &contributions, &[&check]).is_err());
        assert_eq!(check.calls.load(Ordering::Relaxed), 0);
        run(&admitted, base, &contributions, &[&check]).unwrap();
        assert_eq!(check.calls.load(Ordering::Relaxed), 1);
    }
}
