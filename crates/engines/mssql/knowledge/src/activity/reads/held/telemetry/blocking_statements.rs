//! A single bounded lookup of SQL that the original poll named. It makes no new observation of the wait.
use super::super::{
    RequestLocator,
    blocking::{BlockingScope, LARGEST_TEXT},
    database_context,
};
use super::{ActivityReader, HeldRequest, SqlServerSession};
use crate::activity::blocking::BlockingLookup;
use crate::local_source::Detail;
use crate::request_work::asked_texts::AskedTexts;
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, activity::MAX_CHAIN_MEMBERS};

/// Before and after proofs, one current load reading and one request for all client texts.
const AUTHORITY_QUERIES: u32 = 3;
const MAX_QUERIES: u32 = 2 * AUTHORITY_QUERIES + 1 + 1 + super::participants::AFTER_A_STOP_QUERIES;

pub fn budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: MAX_CHAIN_MEMBERS as u32,
        max_snapshot_rows: MAX_CHAIN_MEMBERS as u32,
        page_bytes: 256 * 1024,
        total_bytes: 512 * 1024,
        max_sql_bytes: LARGEST_TEXT,
        max_queries: MAX_QUERIES,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::default()
    })
}

pub struct StatementRequest(pub BlockingLookup);
pub struct StatementRead {
    pub context: NativeReadContext,
    pub texts: AskedTexts,
}

#[async_trait::async_trait]
impl HeldRequest for StatementRequest {
    type Frame = StatementRead;
    type Proof = ();

    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let lookup = &self.0;
        if reader.observed || !lookup.waits_for_lock || !RequestLocator::accepts(lookup.origin.as_origin().work()) {
            return Err(CollectionStop::InvalidPage.error());
        }
        reader.observed = true;
        let (before, _) = database_context::read_initial(reader, Detail::Authority).await?;
        let scope = BlockingScope::resolve(&before, lookup)?;
        if !RequestLocator::belongs_to(lookup.origin.as_origin().work(), before.database_id)
            || !lookup.recorded.iter().all(|work| work.belongs_to(before.database_id))
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        reader.admit_blocking(&scope).await?;
        before.check_transport(reader.connection_generation())?;
        let texts = reader.read_client_texts(&lookup.recorded).await?;
        before.check_transport(reader.connection_generation())?;
        let (after, _) = database_context::read_again(reader, &before, Detail::Authority).await?;
        BlockingScope::resolve(&after, lookup)?;
        let context = before.completed(&after)?;
        Ok((StatementRead { context, texts }, ()))
    }
}
