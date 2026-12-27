//! The rows that a question about one request promised: everybody who has or wants memory from the same place, or the
//! request that waits to compile and the gateways before it.
use super::{
    compiler::{CompilerParticipants, focus::CompilerEvidence},
    memory::focus::GrantReferences,
};
use crate::facts::{
    MssqlFact,
    snapshot::{FactIn, OwnSource, SnapshotSample},
};
use culprit_protocol::{
    CollectionTarget,
    activity::{ActivityLock, RequestPoint, RequestSession},
    own_promised_rows::{OwnPromises, PromisedRows},
};

#[derive(Default)]
struct Participants {
    grants: GrantReferences,
    compilation: CompilerParticipants,
}

impl Participants {
    /// `records` is what the header of the read counted. Another engine's database keeps no promise of SQL Server.
    fn keep_promise<Session: RequestSession, Lock: ActivityLock, Source, Row>(
        &self,
        scope: &MssqlFact<RequestPoint<Session, Lock>, Source, Row>,
        target: &CollectionTarget,
        records: Option<u32>,
    ) -> bool {
        if target.engine() != crate::ID {
            return false;
        }
        match scope {
            MssqlFact::FocusedRequestMemoryScope { result } => {
                result.point().zip(records).is_some_and(|(point, records)| self.grants.complete(&point, records))
            }
            MssqlFact::FocusedCompilationAdmissionScope { result } => result.matches_participants(&self.compilation),
            _ => true,
        }
    }
}

impl<Source: OwnSource> PromisedRows<Source> for Participants {
    fn record(&mut self, row: &Source::Row) {
        if let Some(input) = row.compiler_input() {
            input.record(&mut self.compilation);
        }
        if let Some(MssqlFact::ExecutionGrant(grant)) = row.native_fact() {
            self.grants.record(grant);
        }
    }

    fn are_complete(&self, source: &Source) -> bool {
        let records = source.operational_header().map(|header| header.records);
        source.lend().is_none_or(|scope| self.keep_promise(scope, source.target_partition().0, records))
    }
}

impl<Source: OwnSource> OwnPromises<Source> for FactIn<Source::Row> {
    fn promised_rows() -> Box<dyn PromisedRows<Source>> {
        Box::new(Participants::default())
    }
}

#[cfg(test)]
mod tests;
