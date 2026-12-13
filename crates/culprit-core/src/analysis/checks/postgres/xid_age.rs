//! Project qualified data-holder evidence for the PostgreSQL age diagnosis.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::TableMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Capability, CheckId, t};
use culprit_postgres_knowledge::xid_age::XidAgeDiagnosis;

const ID: &str = "xid-age";

pub fn xid_age_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.xid_age.info.title"),
        category: Category::Maintenance,
        engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
        requires: vec![Capability::TableStats],
        description: t!("check.xid_age.info.description"),
    })
}

check!(XidAgeCheck: xid_age_info, kit = run, evidence = &[Evidence::Tables(TableMeasure::Xid)]);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &culprit_model::SnapshotBase) -> XidAgeDiagnosis {
    XidAgeDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(
            crate::analysis::portable::scan_origin(source, base),
            super::super::maintenance::data_cleanup_holders(source.wire()),
        ),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind(source, scan.base())])?
        .into_iter()
        .map(Finding::from)
        .collect())
}
