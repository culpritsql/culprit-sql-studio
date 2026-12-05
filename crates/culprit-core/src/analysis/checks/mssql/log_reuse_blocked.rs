//! Select log allocation evidence for the owner diagnosis; native exact counts take precedence.

use crate::analysis::evidence::{Observation, Requirement as Evidence};
use crate::{FileKind, FileScope, Finding};
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{SnapshotBase, t};
use culprit_mssql::pressure_checks::log_reuse::{LogBytes, LogOccupancyReading, LogReading, LogReuseDiagnosis};

const ID: &str = "log-reuse-blocked";

pub fn log_reuse_blocked_info(_engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.log_reuse_blocked.info.title"),
        category: Category::Configuration,
        engines: vec![crate::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.log_reuse_blocked.info.description"),
    }
}

check!(
    LogReuseBlockedCheck: log_reuse_blocked_info,
    kit = run,
    evidence = &[Evidence::Observed(Observation::Spaces, &[crate::source_id::LOG_CAPACITY])],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &SnapshotBase) -> LogReuseDiagnosis {
    let snapshot = source.wire();
    let readings = crate::analysis::storage::AllocationEvidence::from_snapshot(snapshot)
        .map(|admitted| {
            snapshot
                .spaces()
                .filter(|space| space.kind == FileKind::Log && space.scope != FileScope::Server)
                .filter_map(|space| {
                    let (reading, reuse_wait) = if let Some(native) = admitted.space(space) {
                        (
                            LogOccupancyReading::Exact(LogBytes {
                                total_bytes: native.total_bytes.clone()?,
                                used_bytes: native.used_bytes.clone()?,
                                limit_bytes: native.limit_bytes.clone(),
                                growth_enabled: native.growth_enabled,
                            }),
                            native.reuse_wait.clone(),
                        )
                    } else {
                        (
                            LogOccupancyReading::Chart(LogBytes {
                                total_bytes: space.total_bytes,
                                used_bytes: space.used_bytes,
                                limit_bytes: space.limit_bytes,
                                growth_enabled: space.growth_enabled,
                            }),
                            space.reuse_wait.clone(),
                        )
                    };
                    Some(LogReading {
                        name: space.name.clone(),
                        subject_key: crate::redact::shareable_name(&space.name),
                        reading,
                        reuse_wait,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    LogReuseDiagnosis::bind(Contributed::new(crate::analysis::portable::scan_origin(source, base), readings))
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Severity, SnapshotDraft as Snapshot, operations::SpaceUsage};

    fn log_snapshot(used: f64, total: f64, growth_enabled: bool, reuse_wait: Option<&str>) -> Snapshot {
        let mut s: Snapshot =
            serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
                .unwrap();
        s.observations.clear();
        s.push_space(SpaceUsage {
            origin: None,
            name: "Transaction log".into(),
            kind: FileKind::Log,
            scope: FileScope::Database,
            total_bytes: total,
            used_bytes: used,
            parts: Vec::new(),
            growth_enabled: Some(growth_enabled),
            limit_bytes: Some(total),
            reuse_wait: reuse_wait.map(str::to_owned),
        });
        s
    }

    #[test]
    fn constrained_log_held_by_active_transaction_or_cdc_fires_high_before_error_9002() {
        for (reason, expected_phrase) in [
            ("ACTIVE_TRANSACTION", "DBCC OPENTRAN"),
            ("REPLICATION", "CDC"),
            ("AVAILABILITY_REPLICA", "Availability Group"),
        ] {
            let snap = log_snapshot(900.0, 1000.0, false, Some(reason));
            let findings = crate::analysis::checks::test_kit_run(&LogReuseBlockedCheck, &snap);
            assert_eq!(findings.len(), 1, "{reason}");
            assert_eq!(findings[0].severity, Severity::High, "{reason}");
            assert!(findings[0].title.contains(reason), "{reason}");
            assert!(findings[0].summary.contains("9002"), "{reason}");
            assert!(findings[0].fix.as_ref().unwrap().summary.contains(expected_phrase), "{reason}");
        }
    }

    #[test]
    fn benign_nothing_checkpoint_or_headroom_log_backup_never_false_flags() {
        assert!(
            crate::analysis::checks::test_kit_run(
                &LogReuseBlockedCheck,
                &log_snapshot(950.0, 1000.0, false, Some("NOTHING"))
            )
            .is_empty()
        );
        assert!(
            crate::analysis::checks::test_kit_run(
                &LogReuseBlockedCheck,
                &log_snapshot(950.0, 1000.0, false, Some("CHECKPOINT"))
            )
            .is_empty()
        );
        assert!(
            crate::analysis::checks::test_kit_run(
                &LogReuseBlockedCheck,
                &log_snapshot(500.0, 1000.0, false, Some("ACTIVE_TRANSACTION"))
            )
            .is_empty()
        );
        let mut growable = log_snapshot(800.0, 1000.0, true, Some("LOG_BACKUP"));
        growable.spaces_mut().next().unwrap().limit_bytes = Some(10_000.0);
        assert!(crate::analysis::checks::test_kit_run(&LogReuseBlockedCheck, &growable).is_empty());
    }
}
