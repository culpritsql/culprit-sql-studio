//! Which statements the answer about query memory names. Their plans say what needs the memory.
use super::{ExecutionGrantObservation, RequestGrantAssociation};
use crate::plan_cache::runtime::CachedStatementLocator;
use crate::request_work::participant::RequestObservation;
use crate::source_read::{
    named_statement::{MemoryRequests, NamedStatement, StatementShare},
    statement_definitions::MAX_SELECTED_STATEMENTS,
};
use culprit_model::Counter;
use std::cmp::Reverse;

impl<Request: RequestObservation> ExecutionGrantObservation<Request> {
    /// The statement that the request ran when the server was asked. The memory can belong to an earlier one of it, such
    /// as an open cursor, and only the plan shows that.
    fn statement(&self) -> Option<CachedStatementLocator> {
        // Otherwise the plan of the grant can be another one than the request runs.
        let is_its_own = self.request_association == RequestGrantAssociation::GenerationChecked;
        let plan = self.native_properties.get("plan_handle").filter(|_| is_its_own)?;
        CachedStatementLocator::of(self.request.as_ref()?.statement_identity()?, plan.into())
    }

    fn amount(&self) -> Option<Counter> {
        if self.has_positive_reservation() { self.granted_kibibytes } else { self.requested_kibibytes }
    }
}

/// The statement of the incident comes first, then those with the most memory. The rows are of one semaphore.
pub(super) fn named<'r, Request: RequestObservation + 'r>(
    subject: &ExecutionGrantObservation<Request>,
    grants: impl Iterator<Item = &'r ExecutionGrantObservation<Request>>,
) -> Vec<NamedStatement> {
    let mut grants = grants.collect::<Vec<_>>();
    // The identity decides between equals, so the same rows in another order name the same statements.
    grants.sort_by_key(|grant| (Reverse(grant.amount().map(Counter::get)), &grant.identity));
    let mut named: Vec<NamedStatement> = Vec::new();
    for grant in grants {
        let (Some(locator), Some(request)) = (grant.statement(), &grant.request) else { continue };
        let at = named.iter().position(|earlier| earlier.locator.is_same(&locator)).unwrap_or_else(|| {
            let had = StatementShare::QueryMemory { holding: MemoryRequests::NONE, waiting: MemoryRequests::NONE };
            named.push(NamedStatement { locator, had });
            named.len() - 1
        });
        let StatementShare::QueryMemory { holding, waiting } = &mut named[at].had;
        let share = if grant.has_positive_reservation() { holding } else { waiting };
        share.add(request.key(), grant.amount());
    }
    let own = subject.statement();
    named.sort_by_key(|statement| {
        let StatementShare::QueryMemory { holding, waiting } = &statement.had;
        let is_own = own.as_ref().is_some_and(|own| own.is_same(&statement.locator));
        (!is_own, Reverse(holding.kibibytes.get()), Reverse(waiting.kibibytes.get()))
    });
    named.truncate(MAX_SELECTED_STATEMENTS);
    named
}

#[cfg(test)]
mod tests;
