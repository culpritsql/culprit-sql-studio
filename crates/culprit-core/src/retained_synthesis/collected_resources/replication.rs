//! Original replication captures use the same pure explanation as scans, without reopening a provider.
use super::{
    CollectionDescription, EvidenceCapture, ReplicationObservation, ReplicationSnapshot, Result, SnapshotDataset,
};
use crate::collected_resource_analysis::CollectedReplicationAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::locate_error;
#[cfg(test)]
use {
    super::{DeliveryProblem, SourceObservation, StateSnapshotDescription},
    culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity},
    culprit_protocol::SourcePartition,
};

pub fn replication(capture: &EvidenceCapture) -> Result<CollectedReplicationAnalysis> {
    replication_impl(capture, None)
}

pub fn replication_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedReplicationAnalysis> {
    replication_impl(capture, Some(roster))
}

fn replication_impl(
    capture: &EvidenceCapture,
    roster: Option<&culprit_model::Roster>,
) -> Result<CollectedReplicationAnalysis> {
    let inputs = CapturedRows::<ReplicationObservation>::sources(capture, SnapshotDataset::Replication)?;
    let mut rows = Vec::new();
    for input in inputs {
        rows.extend(input.into_rows().into_iter().cloned());
    }
    let report = explain_read_impl(capture.source(), rows, capture.is_read_complete(), roster)?;
    Ok(CollectedReplicationAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}

/// The same original-source interpretation serves local authenticated files and warehouse captures.
pub fn explain_read(
    source: &CollectionDescription,
    rows: Vec<ReplicationObservation>,
    read_complete: bool,
) -> Result<culprit_protocol::reports::replication_report::ReplicationReport> {
    explain_read_impl(source, rows, read_complete, None)
}

fn explain_read_impl(
    source: &CollectionDescription,
    rows: Vec<ReplicationObservation>,
    read_complete: bool,
    roster: Option<&culprit_model::Roster>,
) -> Result<culprit_protocol::reports::replication_report::ReplicationReport> {
    let snapshot = ReplicationSnapshot::from_source(source, rows)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    if let Some(roster) = roster {
        roster.admit_value(&(source, &snapshot))?;
    }
    culprit_core::analysis::replication::explain(&snapshot, read_complete)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
}

#[cfg(test)]
mod tests {
    use super::{
        CollectionDescription, DeliveryProblem, SnapshotDataset, SourceContinuity, SourceObservation, SourcePartition,
        StateSnapshotDescription, StateSourceCoverage, explain_read,
    };
    use culprit_model::identity::DatabaseIdentity;

    #[test]
    fn a_rejected_view_keeps_its_rule_when_synthesis_returns_integrity() {
        let source = CollectionDescription {
            target: DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::POSTGRES,
                "shop",
                "fixture.invalid",
                5432,
                None,
            )
            .into(),
            partition: SourcePartition::Target,
            source: "replication-state".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Replication,
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::observed("pg_replication_slots".into(), 1, false)],
            }),
        };
        assert!(explain_read(&source, vec![], false).is_ok());
        let error = explain_read(&source, vec![], true).unwrap_err();
        assert_eq!(error.diagnostic().unwrap().locator(), Some("view.replication.read"));
        assert_eq!(
            serde_json::to_string(&error).unwrap(),
            serde_json::to_string(&DeliveryProblem::Integrity.error()).unwrap(),
        );
    }
}
