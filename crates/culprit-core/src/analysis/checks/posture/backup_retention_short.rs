//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::PostureMeasure;
use culprit_checks::posture::backup_retention_short as portable;
use culprit_model::{
    CheckId,
    finding::{Category, CheckInfo},
    t,
};

const ID: &str = "backup-retention-short";

pub fn backup_retention_short_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let declaration = portable::declaration(CheckId::parse(ID).expect("declared check ID"));
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        category: Category::Posture,
        title: t!("check.backup_retention_short.info.title"),
        description: t!("check.backup_retention_short.info.description"),
        engines: engines
            .roster()
            .engines()
            .filter(|owner| declaration.applies(*owner))
            .map(|owner| owner.id())
            .collect(),
        requires: vec![],
    }
}

check!(BackupRetentionShortCheck: backup_retention_short_info, kit = run, evidence = &[Evidence::Posture(PostureMeasure::BackupRetention)]);

pub(super) fn bind(input: super::PostureInput<'_>) -> portable::PostureDiagnosis<'_> {
    portable::bind(input, CheckId::parse(ID).expect("declared check ID"))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let binding = bind(super::project(source.wire(), scan.base()));
    Ok(culprit_checks::analyze(scan, source.roster(), &[&binding])?.into_iter().map(Finding::from).collect())
}
