//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::PostureMeasure;
use culprit_checks::posture::integrity_check_overdue as portable;
use culprit_model::{
    CheckId,
    finding::{Category, CheckInfo},
    t,
};

const ID: &str = "integrity-check-overdue";

pub fn integrity_check_overdue_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let declaration = portable::declaration(CheckId::parse(ID).expect("declared check ID"));
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        category: Category::Posture,
        title: t!("check.integrity_check_overdue.info.title"),
        description: t!("check.integrity_check_overdue.info.description"),
        engines: engines
            .roster()
            .engines()
            .filter(|owner| declaration.applies(*owner))
            .map(|owner| owner.id())
            .collect(),
        requires: vec![],
    }
}

check!(IntegrityCheckOverdueCheck: integrity_check_overdue_info, kit = run, evidence = &[Evidence::Posture(PostureMeasure::IntegrityCheck)]);

pub(super) fn bind(input: super::PostureInput<'_>) -> portable::PostureDiagnosis<'_> {
    portable::bind(input, CheckId::parse(ID).expect("declared check ID"))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let binding = bind(super::project(source.wire(), scan.base()));
    Ok(culprit_checks::analyze(scan, source.roster(), &[&binding])?.into_iter().map(Finding::from).collect())
}
