//! One optional event catalog acquisition feeds scans and the existing retained Jobs owner.
use crate::{
    connect::{Connector, Scope},
    native::{self, scheduled_events as events},
    read::{OwnedRead, ReadSession, confirmed_result},
    sources,
};
use culprit_model::{Coverage, Result, SourceState};
use culprit_mysql_knowledge::{frozen_capture::FrozenCapture, jobs::EventAcquisition};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::{ClientReadMetrics, NativeFrozenCapture};
use std::sync::Arc;

pub(crate) use culprit_mysql_knowledge::jobs::event_budget as bounded_budget;
pub(crate) async fn collect(
    connector: Arc<Connector>,
    validate_wire: crate::ScanEventWireValidation,
) -> (Option<EventAcquisition>, Coverage) {
    let budget = bounded_budget(&CollectionBudget::default());
    let mut reader = ReadSession::new(connector.clone(), budget.clone(), Scope::Server);
    collect_from(&mut reader, &connector, &budget, validate_wire).await
}

pub(crate) async fn collect_from<R: OwnedRead>(
    reader: &mut R,
    connector: &Connector,
    budget: &CollectionBudget,
    validate_wire: crate::ScanEventWireValidation,
) -> (Option<EventAcquisition>, Coverage) {
    let result = events::capture(reader, connector.target(), budget).await.and_then(|captured| {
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
struct Reader<R = ReadSession> {
    io: R,
    connector: Arc<Connector>,
    context: Option<(events::Context, String)>,
    budget: CollectionBudget,
}

pub(crate) fn source(connector: Arc<Connector>, budget: &CollectionBudget) -> crate::telemetry::FrozenReader {
    let io = ReadSession::new(connector.clone(), budget.clone(), Scope::Server);
    Box::new(Reader { io, connector, context: None, budget: budget.clone() })
}

#[async_trait::async_trait]
impl<R: OwnedRead> NativeFrozenCapture for Reader<R> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        let captured = events::capture(&mut self.io, self.connector.target(), &self.budget).await?;
        self.context = Some((captured.context, captured.snapshot.context.observed_until.clone()));
        Ok(FrozenCapture::ScheduledEvents(Box::new(captured.snapshot)))
    }

    async fn verify(&mut self) -> Result<bool> {
        let (before, until) = self.context.as_ref().ok_or_else(native::invalid)?;
        let after = events::Context::read(&mut self.io, self.connector.target()).await?;
        Ok(before.verifies(&after, until))
    }
    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.read_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(test)]
mod tests;
