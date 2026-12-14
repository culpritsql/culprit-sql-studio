//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::PostureMeasure;
use culprit_checks::posture::audit_disabled as portable;
use culprit_model::{
    CheckId,
    finding::{Category, CheckInfo},
    t,
};

const ID: &str = "audit-disabled";

pub fn audit_disabled_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let declaration = portable::declaration(CheckId::parse(ID).expect("declared check ID"));
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        category: Category::Posture,
        title: t!("check.audit_disabled.info.title"),
        description: t!("check.audit_disabled.info.description"),
        engines: engines
            .roster()
            .engines()
            .filter(|owner| declaration.applies(*owner))
            .map(|owner| owner.id())
            .collect(),
        requires: vec![],
    }
}

check!(AuditDisabledCheck: audit_disabled_info, kit = run, evidence = &[Evidence::Posture(PostureMeasure::Auditing)]);

pub(super) fn bind(input: super::PostureInput<'_>) -> portable::PostureDiagnosis<'_> {
    portable::bind(input, CheckId::parse(ID).expect("declared check ID"))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.posture()))
}
