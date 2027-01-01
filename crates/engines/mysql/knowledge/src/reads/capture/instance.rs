//! A source releases a frozen instance observation only after verifying its original native owner.
use crate::{
    frozen_capture::FrozenCapture,
    reads::{native::instance::Platform, session::QueryRead},
};
use culprit_model::{Result, SharedResourceIdentity};
use culprit_protocol::CollectionBudget;
use std::future::Future;

pub trait InstanceQuery: Send + 'static {
    type Context: Send + Sync;
    /// Whether this server can have such rows at all. Only then a host learns that it can ask for them.
    fn is_offered(platform: &Platform) -> bool;
    /// How many rows fit into what the host allows.
    fn row_limit(budget: &CollectionBudget) -> usize;
    fn observe(
        reader: &mut impl QueryRead,
        expected: &SharedResourceIdentity,
        limit: usize,
    ) -> impl Future<Output = Result<(FrozenCapture, Self::Context)>> + Send;
    fn verify(reader: &mut impl QueryRead, before: &Self::Context) -> impl Future<Output = Result<bool>> + Send;
}
