//! A read of a whole database or server, and its final owner check, share a single held session.
use super::profile::CaptureHost;
use crate::{
    frozen_capture::FrozenCapture,
    reads::{native::scheduled_events as events, session::QueryRead},
};
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
use std::future::Future;

pub trait DatabaseQuery: Send + Sync + 'static {
    type Context: Send + Sync;
    fn budget(requested: &CollectionBudget) -> CollectionBudget;
    fn observe(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        budget: &CollectionBudget,
    ) -> impl Future<Output = Result<(FrozenCapture, Self::Context)>> + Send;
    fn verify(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        before: &Self::Context,
    ) -> impl Future<Output = Result<bool>> + Send;
}

pub struct ScheduledEvents;
impl DatabaseQuery for ScheduledEvents {
    type Context = (events::Context, String);
    fn budget(requested: &CollectionBudget) -> CollectionBudget {
        crate::jobs::event_budget(requested)
    }
    async fn observe(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        budget: &CollectionBudget,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let captured = events::capture(reader, host.target(), budget).await?;
        let context = (captured.context, captured.snapshot.context.observed_until.clone());
        Ok((FrozenCapture::ScheduledEvents(Box::new(captured.snapshot)), context))
    }
    async fn verify(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        before: &Self::Context,
    ) -> Result<bool> {
        let (before, until) = before;
        let after = events::Context::read(reader, host.target(), Some(before)).await?;
        Ok(before.verifies(&after, until))
    }
}
