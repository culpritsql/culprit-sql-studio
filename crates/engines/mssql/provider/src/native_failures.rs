//! Bind the declared Extended Events read to an owned native session.
use crate::conn::Pool;
use crate::read::{FrozenReader, ReadSession};

use culprit_model::Result;

use culprit_mssql_knowledge::native_failures::extended_events::ExtendedEventsFrame;
pub(crate) use culprit_mssql_knowledge::native_failures::reads::*;
use culprit_protocol::{CollectionBudget, CollectionSubject};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub fn collection_budget(caller: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(culprit_mssql_knowledge::capture_recipes::limits::EXTENDED_EVENTS, caller)
}

pub type ExtendedEventsCapture =
    Box<dyn NativeFrozenCapture<Frame = ExtendedEventsFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    subject: &CollectionSubject,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<ExtendedEventsCapture> {
    let budget = collection_budget(budget);
    let capture = Capture::new(subject, budget.max_snapshot_rows, host, port)?;
    let io = ReadSession::collection(pool, budget)?;
    Ok(Box::new(FrozenReader::bind(io, capture)))
}

#[cfg(test)]
use crate::sources;
#[cfg(test)]
use crate::{
    database_identity,
    read::{Parameter, ReadError},
};
#[cfg(test)]
use culprit_mssql_knowledge::scan::areas::native_failures::collect_from;
#[cfg(test)]
use culprit_protocol::CollectionStop;

#[cfg(test)]
use culprit_model::{Error, ErrorCode};

#[cfg(test)]
mod tests;
