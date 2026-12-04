//! Run the selected check registrations over the portable data of one retained scan.
pub mod catalogs;

use crate::report_parts::{ScanReport, open_scan, rank_findings};
use culprit_check_kit::{Check, Contributions};
use culprit_model::{Result, Roster, SnapshotBase};
use std::collections::BTreeSet;

pub fn analyze_scan(
    base: &SnapshotBase,
    contributions: &Contributions,
    roster: &Roster,
    checks: &[&dyn Check],
) -> Result<ScanReport> {
    let scan = open_scan(roster, base, contributions)?;
    let owner = scan.engine();
    let mut ids = BTreeSet::new();
    let mut findings = Vec::new();
    for check in checks {
        let declaration = check.declaration();
        if ids.insert(&declaration.id) && declaration.applies(owner) {
            let returned = check.run(&scan)?;
            roster.admit_value(&returned)?;
            findings.extend(returned);
        }
    }
    rank_findings(&mut findings);
    Ok(ScanReport { findings, sections: contributions.sections.clone() })
}
