//! Project qualified cluster status into its owner diagnosis.

use crate::analysis::evidence::Requirement as Evidence;
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SnapshotBase, t};
use culprit_mysql_knowledge::checks::{ClusterHealthDiagnosis, ClusterReading};

fn has_cluster_health(snapshot: &Snapshot) -> bool {
    crate::facts::mysql::cluster_health(snapshot).is_some()
}

pub fn cluster_health_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: CheckId::parse("cluster-health").expect("declared check ID"),
        title: t!("check.cluster_health.info.title"),
        category: Category::Configuration,
        engines: vec![crate::engine_ids::MYSQL],
        requires: vec![],
        description: t!("check.cluster_health.info.description"),
    })
}

check!(
    ClusterHealthCheck: cluster_health_info,
    kit = run,
    evidence = &[Evidence::ObservedFn(has_cluster_health, &[crate::source_id::CLUSTER_HEALTH])],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> ClusterHealthDiagnosis {
    let health = crate::facts::mysql::cluster_health(source.wire()).map(|health| ClusterReading {
        ready: health.ready,
        connected: health.connected,
        primary_component: health.primary_component,
        local_state: health.local_state.clone(),
        flow_control_paused: health.flow_control_paused,
    });
    ClusterHealthDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), health))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{analysis::checks::test_kit_run, operations::ClusterHealth};

    #[test]
    fn cluster_health_checks_only_observed_unavailability_or_material_flow_control() {
        let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MYSQL);
        assert!(test_kit_run(&ClusterHealthCheck, &snapshot).is_empty());
        for (ready, paused, expected) in [(None, 0.0, false), (Some(true), 0.1, true), (Some(false), 0.0, true)] {
            crate::facts::mysql::set_cluster_health(
                &mut snapshot,
                Some(ClusterHealth { ready, flow_control_paused: Some(paused), ..Default::default() }),
            );
            let findings = test_kit_run(&ClusterHealthCheck, &snapshot);
            assert_eq!(!findings.is_empty(), expected);
            if let Some(finding) = findings.first() {
                assert!(finding.metrics.iter().any(|metric| metric.value == paused));
                assert_eq!(
                    finding.facts.signal_slot,
                    Some(culprit_model::finding::DashboardSignalSlot::OperationalHealth)
                );
            }
        }
    }
}
