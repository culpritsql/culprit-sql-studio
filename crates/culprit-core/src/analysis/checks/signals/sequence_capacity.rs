//! Supply observed sequence and partition evidence to the portable capacity diagnosis.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::Observation;
use culprit_check_kit::partition_tail::PartitionPolicy;
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::sequence_capacity::{CapacityEvidence, SequenceCapacityDiagnosis};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SnapshotBase, t};

pub fn sequence_capacity_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse("sequence-capacity").expect("declared check ID"),
        title: t!("check.sequence_capacity.info.title"),
        category: Category::Maintenance,
        engines: engines.where_supported(|s| s.operational_signals),
        requires: vec![],
        description: t!("check.sequence_capacity.info.description"),
    }
}

check!(
    SequenceCapacityCheck: sequence_capacity_info,
    kit = run,
    evidence = &[Evidence::Observed(Observation::Sequences, &[crate::source_id::SEQUENCE_CAPACITY])],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> SequenceCapacityDiagnosis {
    let snapshot = source.wire();
    let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
    let partitions = match crate::analysis::partition_tail::policy(source.engine()) {
        Some(PartitionPolicy::SequenceCapacity(bounds)) => bounds.expiring(base),
        _ => Vec::new(),
    };
    let evidence = CapacityEvidence {
        sequences: snapshot.sequences().cloned().collect(),
        partitions,
        index_catalog: crate::analysis::evidence::index_catalog_in(snapshot, access).is_none(),
    };
    SequenceCapacityDiagnosis::bind(
        CheckId::parse("sequence-capacity").expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), evidence),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}
