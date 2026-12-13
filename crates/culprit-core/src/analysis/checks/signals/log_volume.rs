//! Supply the log check with the admitted index observation window and native policies.

use super::{Category, CheckInfo, Finding, t};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::log_volume::LogVolumeDiagnosis;
use culprit_model::{CheckId, SnapshotBase};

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

pub(crate) fn bind<'s>(source: crate::ResolvedSnapshot<'s>, base: &SnapshotBase) -> LogVolumeDiagnosis<'s> {
    let usage = crate::analysis::indexes::diagnosis::usage(source.wire(), source.engine().spec());
    LogVolumeDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        source.policies(),
        source.plans(),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), usage),
        crate::analysis::support::query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}
