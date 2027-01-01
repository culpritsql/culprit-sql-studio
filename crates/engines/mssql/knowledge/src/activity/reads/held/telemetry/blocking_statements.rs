//! A single bounded lookup of SQL that the original poll named. It makes no new observation of the wait.
use super::super::{
    RequestLocator,
    blocking::{BlockingScope, LARGEST_TEXT},
    census_scope::CensusScope,
    database_context,
};
use super::{ActivityReader, HeldRequest, SqlServerSession};
use crate::activity::blocking::BlockingLookup;
use crate::local_source::Detail;
use crate::request_work::asked_texts::AskedTexts;
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, activity::MAX_CHAIN_MEMBERS};

/// Before and after proofs, one current load reading and one request for all client texts.
const MAX_QUERIES: u32 = database_context::CHECKED_SOURCE_QUERIES + 1 + 1 + super::participants::AFTER_A_STOP_QUERIES;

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
        BlockingScope::resolve(&before, lookup)?;
        let (origin, recorded) = (lookup.origin.as_origin(), &lookup.recorded);
        let scope = CensusScope::of_request(&origin)?;
        if scope.only_database(before.database_id).is_some_and(|database| {
            !RequestLocator::belongs_to(origin.work(), database)
                || !recorded.iter().all(|work| work.belongs_to(database))
        }) {
            return Err(CollectionStop::SourceChanged.error());
        }
        reader.admit_investigation(&before).await?;
        let texts = reader.read_client_texts(&lookup.recorded).await?;
        let after = database_context::final_proof(reader, &before, Detail::Authority).await?;
        BlockingScope::resolve(&after, lookup)?;
        let context = scope.native_context(&before, &after)?;
        Ok((StatementRead { context, texts }, ()))
    }
}
