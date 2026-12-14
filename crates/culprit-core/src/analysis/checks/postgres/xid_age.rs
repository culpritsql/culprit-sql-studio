//! Project qualified data-holder evidence for the PostgreSQL age diagnosis.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Contributed;
use culprit_check_kit::evidence::requirements::TableMeasure;
use culprit_model::finding::CheckInfo;
use culprit_model::t;
use culprit_postgres_knowledge::xid_age::XidAgeDiagnosis;

pub fn xid_age_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_postgres_knowledge::xid_age::DECLARATION.info(
        engines.roster().engines(),
        t!("check.xid_age.info.title"),
        t!("check.xid_age.info.description"),
    )
}

check!(XidAgeCheck: xid_age_info, kit = run, evidence = &[Evidence::Tables(TableMeasure::Xid)]);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &culprit_model::SnapshotBase) -> XidAgeDiagnosis {
    XidAgeDiagnosis::bind(Contributed::new(
        crate::analysis::portable::scan_origin(source, base),
        super::super::maintenance::data_cleanup_holders(source.wire()),
    ))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}
