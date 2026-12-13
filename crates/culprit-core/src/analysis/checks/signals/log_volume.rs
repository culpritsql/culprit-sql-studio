//! Supply the log check with the admitted index observation window and native policies.

use super::{Category, CheckInfo, Finding, t};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::indexes::AdmittedCatalog;
use culprit_checks::log_volume::LogVolumeDiagnosis;
use culprit_model::CheckId;

const ID: &str = "log-volume";

pub fn log_volume_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.log_volume.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.large_rows_or_log_or_planning),
        requires: vec![],
        description: t!("check.log_volume.info.description"),
    }
}

check!(LogVolumeCheck: log_volume_info, kit = run, evidence = &[Evidence::Query(QueryMeasure::LogBytes)]);

pub(crate) fn bind<'s>(source: crate::ResolvedSnapshot<'s>, catalog: AdmittedCatalog<'s>) -> LogVolumeDiagnosis<'s> {
    LogVolumeDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        source.policies(),
        source.plans(),
        catalog,
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let catalog = crate::analysis::indexes::diagnosis::admitted_catalog(source, scan)?;
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, catalog))
}
