use super::*;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::{
    activity::reads::census_scope::CensusScope,
    request_work::memory::capture::{GrantLookup, GrantParticipants, GrantRead},
};
use culprit_protocol::{CollectionStop, LocalResourceReadScope, source_read::SourceReadExecutionScope};

mod focused;
mod output;
mod population;
mod profile;

type GrantReader<R> = Reader<R, GrantRequest>;

fn from_reader<R: NativeRead>(reader: ActivityReader<R>, lookup: Option<GrantLookup>) -> GrantReader<R> {
    let request = match lookup {
        Some(lookup) => GrantRequest::About(Box::new(lookup)),
        None => GrantRequest::Everybody(CensusScope::Database),
    };
    Reader::new(reader, request)
}

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.current-request-memory", requested)
}

/// The request that an earlier capture of all grants kept.
fn lookup(captured: &GrantRead, with_execution: bool) -> GrantLookup {
    let original = captured.grants[0].request.as_ref().unwrap();
    let origin = RequestOrigin {
        target: &captured.context.target,
        partition: &captured.context.partition,
        database_writable: captured.context.database_writable,
        observed_at: &captured.context.observed_until,
        actor: &original.key,
        statement_identity: original.statement_identity.as_ref(),
        code: original.code.as_ref().map(|code| &code.identity),
    }
    .into_owned();
    let execution = with_execution.then(|| LocalResourceReadScope::from_context(&captured.context).unwrap().into());
    GrantLookup { origin, epoch: captured.context.partition.native_epoch().map(str::to_owned), execution, ran: None }
}
