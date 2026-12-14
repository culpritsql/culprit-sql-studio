//! Supply the log check with the admitted index observation window and native policies.

use super::{CheckInfo, Finding, t};
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::indexes::AdmittedCatalog;
use culprit_checks::log_volume::LogVolumeDiagnosis;

pub fn log_volume_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_checks::log_volume::DECLARATION.info(
        engines.roster().engines(),
        t!("check.log_volume.info.title"),
        t!("check.log_volume.info.description"),
    )
}

check!(LogVolumeCheck: log_volume_info, kit = run, evidence = &[Evidence::Query(QueryMeasure::LogBytes)]);

pub(crate) fn bind<'s>(source: crate::ResolvedSnapshot<'s>, catalog: AdmittedCatalog<'s>) -> LogVolumeDiagnosis<'s> {
    LogVolumeDiagnosis::bind(source.policies(), source.plans(), catalog)
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.catalog()?))
}
