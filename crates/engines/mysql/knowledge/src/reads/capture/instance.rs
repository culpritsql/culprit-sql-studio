//! A source releases a frozen instance observation only after verifying its original native owner.
use crate::{frozen_capture::FrozenCapture, reads::session::QueryRead};
use culprit_model::{Result, SharedResourceIdentity};
use culprit_protocol::CollectionBudget;
use std::future::Future;

pub trait InstanceQuery: Send + 'static {
    type Context: Send + Sync;
    fn budget(requested: &CollectionBudget) -> CollectionBudget;
    fn row_limit(budget: &CollectionBudget) -> usize {
        budget.max_snapshot_rows as usize
    }
    fn validate(_expected: &SharedResourceIdentity) -> Result<()> {
        Ok(())
    }
    fn observe(
        reader: &mut impl QueryRead,
        expected: &SharedResourceIdentity,
        limit: usize,
    ) -> impl Future<Output = Result<(FrozenCapture, Self::Context)>> + Send;
    fn verify(reader: &mut impl QueryRead, before: &Self::Context) -> impl Future<Output = Result<bool>> + Send;
}

use crate::reads::{
    acquire::native_failures,
    native::{error_log, local_context},
};
pub struct NativeFailures;
impl InstanceQuery for NativeFailures {
    type Context = error_log::context::Context;
    fn budget(requested: &CollectionBudget) -> CollectionBudget {
        native_failures::bounded_budget(requested)
    }

    async fn observe(
        reader: &mut impl QueryRead,
        expected: &SharedResourceIdentity,
        limit: usize,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let limit = error_log::MAX_ROWS.min(limit);
        let captured = native_failures::capture(reader, limit, Some(expected)).await?;
        let complete_scope = !captured.observations.truncated;
        let (snapshot, context) = captured.into_parts();
        let process_epoch = local_context::process_epoch(context.instance.started_second);
        Ok((FrozenCapture::ErrorLog { snapshot, process_epoch, complete_scope }, context))
    }
    async fn verify(reader: &mut impl QueryRead, before: &Self::Context) -> Result<bool> {
        let (after, _) = error_log::context::read(reader).await?;
        Ok(before == &after)
    }
}

use crate::reads::{acquire::session_memory, native::session_memory as native_memory};
pub struct SessionMemory;
impl InstanceQuery for SessionMemory {
    type Context = native_memory::Context;
    fn budget(requested: &CollectionBudget) -> CollectionBudget {
        session_memory::bounded_budget(requested)
    }

    async fn observe(
        reader: &mut impl QueryRead,
        expected: &SharedResourceIdentity,
        limit: usize,
    ) -> Result<(FrozenCapture, Self::Context)> {
        let limit = native_memory::MAX_ROWS.min(limit);
        let captured = session_memory::capture(reader, limit, Some(expected)).await?;
        let coverage = captured.source_coverage();

        Ok((FrozenCapture::SessionMemory { snapshot: captured.snapshot, coverage }, captured.context))
    }
    async fn verify(reader: &mut impl QueryRead, before: &Self::Context) -> Result<bool> {
        let (after, _) = native_memory::context(reader).await?;
        Ok(before == &after)
    }
}
