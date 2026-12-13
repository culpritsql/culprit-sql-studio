//! One optional event catalog acquisition feeds scans and retained history.
use crate::jobs::{EventAcquisition, event_budget as bounded_budget};
use crate::reads::{
    native::scheduled_events as events,
    session::{QueryRead, SessionHost, Target, confirmed_result},
    sources,
};
use culprit_model::{Coverage, SourceState};
use culprit_protocol::{CollectionBudget, SettledSession};
use std::sync::Arc;

pub(super) async fn collect(
    host: Arc<impl SessionHost>,
    validate_wire: super::collect::ScanEventWireValidation,
) -> (Option<EventAcquisition>, Coverage) {
    let budget = bounded_budget(&CollectionBudget::default());
    let mut reader = host.bounded(budget.clone());
    collect_from(&mut reader, host.target(), &budget, validate_wire).await
}

pub(super) async fn collect_from<R: QueryRead + SettledSession>(
    reader: &mut R,
    target: Target<'_>,
    budget: &CollectionBudget,
    validate_wire: super::collect::ScanEventWireValidation,
) -> (Option<EventAcquisition>, Coverage) {
    let result = events::capture(reader, target, budget).await.and_then(|captured| {
        validate_wire(&captured.snapshot, budget)?;
        Ok(captured)
    });
    let result = confirmed_result(reader, result).await;
    let mut coverage = Coverage::default();
    let captured = match result {
        Ok(captured) => {
            let state = &captured.snapshot.sources[0];
            if matches!(state.state, SourceState::Collected | SourceState::Empty) {
                coverage.recorded(&sources::SCHEDULED_EVENTS, state.state, None);
            } else {
                coverage.recorded_message(
                    &sources::SCHEDULED_EVENTS,
                    state.state,
                    culprit_model::message!("provider.mysql.scheduled_events.coverage"),
                );
            }
            Some(captured.snapshot)
        }
        Err(error) => {
            coverage.source_failed(&sources::SCHEDULED_EVENTS, &error);
            None
        }
    };
    (captured, coverage)
}
