//! Paid SQL Server read phases. Preparation and observation each own unqualified session work and actual SET work.
use super::{MssqlSessionReadWork, SourceSessionWork};
use culprit_protocol::CollectionBudget;

#[derive(Clone, Debug, PartialEq)]
pub struct Phase<C> {
    pub queries: u32,
    pub client: C,
    pub session: Option<SourceSessionWork>,
    pub session_setup: C,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Qualification<C> {
    pub aggregate_budget: CollectionBudget,
    pub preparation: Phase<C>,
    pub observer: Phase<C>,
}

pub struct CapturedRead<C> {
    pub client: C,
    pub session: Option<MssqlSessionReadWork<Qualification<C>>>,
}

impl<C> CapturedRead<C> {
    pub fn unqualified(client: C, session: Option<SourceSessionWork>) -> Self {
        Self { client, session: session.map(SourceSessionWork::into_unqualified) }
    }
}
