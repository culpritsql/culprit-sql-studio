//! One actual sealed Activity acquisition supplies an original receipt shared by focused native tests.

use super::owned_fixture;
use culprit_core::telemetry::*;
use culprit_postgres_host::native::recipes::Route;
use culprit_protocol::connection::ConnectionSpec;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition};
use tokio_util::sync::CancellationToken;

pub(super) struct Original {
    pub focus: ActivityRequestFocus,
    capture: owned_fixture::Captured,
}

impl Original {
    pub(super) fn capture(&self) -> &owned_fixture::Captured {
        &self.capture
    }
    pub(super) async fn verify_retained(&mut self) {
        self.capture.verify_original().await;
    }

    pub(super) async fn census(
        &mut self,
        specification: &ConnectionSpec,
        cancellation: &CancellationToken,
    ) -> owned_fixture::Captured {
        self.capture
            .followup(
                specification,
                CollectionRequest {
                    subject: CollectionSubject::Database,
                    selection: CollectionSelection::plain_activity(),
                    budget: CollectionBudget::default(),
                },
                cancellation,
            )
            .await
    }

    pub(super) async fn blocking(
        &mut self,
        specification: &ConnectionSpec,
        cancellation: &CancellationToken,
    ) -> owned_fixture::Captured {
        self.blocking_with_budget(specification, cancellation, CollectionBudget::default()).await
    }
    pub(super) async fn blocking_with_budget(
        &mut self,
        specification: &ConnectionSpec,
        cancellation: &CancellationToken,
        budget: CollectionBudget,
    ) -> owned_fixture::Captured {
        self.capture
            .followup(
                specification,
                CollectionRequest {
                    subject: CollectionSubject::Database,
                    selection: CollectionSelection::focused_blocking(self.focus.clone()),
                    budget: Route::Blocking.bounded(&budget),
                },
                cancellation,
            )
            .await
    }
}

pub(super) async fn original(specification: &ConnectionSpec, pid: i32, cancellation: &CancellationToken) -> Original {
    let captured = owned_fixture::capture_parent(
        specification,
        CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_activity(),
            budget: CollectionBudget::default(),
        },
        cancellation,
    )
    .await;
    let matches = captured
        .records
        .iter()
        .enumerate()
        .filter_map(|(index, exported)| {
            let TelemetryRecord::Activity(row) = &exported.record else { return None };
            (row.key.session.id == pid.to_string()).then_some((index, row))
        })
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1, "one original native backend in the actual Activity capture");
    let (index, row) = matches[0];
    let source = captured.source();
    let frame = source.observation.activity().unwrap();
    let focus = ActivityRequestFocus {
        parent: captured.reference(index),
        target: source.target.clone(),
        partition: source.partition.clone(),
        database_writable: frame.database_writable,
        source: source.source.clone(),
        epoch: frame.epoch.clone().unwrap(),
        original_observed_at: frame.at.clone(),
        original: row.as_ref().clone(),
        statement_identity: row.statement_identity.clone(),
    };
    assert!(focus.matches_parent(source, row, &captured.reference(index)));
    assert!(matches!(focus.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    // The fixture holds its locks until the poll ends. A long wait can trigger one
    // extra read for the blockers, even when both clients have the same login.
    let named_blocker = captured.records.iter().any(|record| {
        matches!(&record.record, TelemetryRecord::Activity(point)
            if point.wait.as_ref().is_some_and(|wait| !wait.owners.is_empty()))
    });
    let poll_queries = 1 + 2 * 2 + 1; // setup, two checks each of database and member, and the activity frame
    assert_eq!(captured.manifest.source_queries, poll_queries + u32::from(named_blocker));
    Original { focus, capture: captured }
}
