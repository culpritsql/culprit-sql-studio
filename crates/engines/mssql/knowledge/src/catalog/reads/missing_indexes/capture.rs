//! Native optimizer recommendations and optional query links from the admitted database catalog.
use crate::{
    catalog::missing_indexes::{MissingIndexFrame, MssqlMissingIndexSnapshot},
    read_sources::catalog::MISSING_INDEXES,
    row::invalid_data,
};
use crate::{
    rights,
    session::{FrozenRequest, Opening, SqlServerSession, source_failure},
    subject::{
        DatabaseAuthority, Identity,
        observation::{DatabaseObservation, DatabasePoint, ObservedDatabase, PointCapture},
    },
};
use culprit_model::{Result, SourceFailure, SourceState, StateSourceCoverage};
use culprit_protocol::CollectionStop;

/// The recommendations for the selected database.
#[derive(Clone, Copy)]
pub struct MissingIndexesRequest;

pub struct Recommendations {
    max_rows: usize,
}

impl FrozenRequest for MissingIndexesRequest {
    type Capture = PointCapture<Recommendations>;
    fn capture(self, Opening { budget, host, port, .. }: Opening) -> Result<Self::Capture> {
        let max_rows = (budget.max_snapshot_rows as usize).min(crate::session::MAX_BUFFERED_FAMILY_ROWS);
        Ok(PointCapture::new(Recommendations { max_rows }, host, port))
    }
}
#[async_trait::async_trait]
impl DatabasePoint for Recommendations {
    type Frame = MissingIndexFrame;
    type Rows = (StateSourceCoverage, Vec<MssqlMissingIndexSnapshot>);
    fn authority(&self) -> DatabaseAuthority {
        DatabaseAuthority::Catalog
    }
    async fn read<S: SqlServerSession>(&self, io: &mut S, database: &DatabaseObservation) -> Result<Self::Rows> {
        let source = MISSING_INDEXES.id.to_owned();
        if !database.metadata_visible {
            return Ok((
                StateSourceCoverage::unavailable(source, SourceFailure::missing(rights::DEFINITION), None),
                vec![],
            ));
        }
        if self.max_rows == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        database.owner.admit(io).await?;
        let database_id = match &database.owner {
            Identity::CatalogDatabase(owner) => Some(owner.database_id()),
            Identity::Database { .. } => None,
            _ => return Err(invalid_data()),
        };
        match super::read_for_database(io, self.max_rows, database_id).await {
            Ok(read) => {
                let failure = read.query_link_failure.map(|error| SourceFailure::of(&error, rights::SERVER_STATE));
                let coverage = StateSourceCoverage::observed(source, read.indexes.len() as u32, failure.is_none())
                    .with_unread_counts(read.unread_counts)
                    .with_failure(failure);
                Ok((coverage, read.indexes))
            }
            Err(error) => Ok((source_failure(source, error, rights::SERVER_STATE)?, vec![])),
        }
    }
    fn frame(&self, observed: &ObservedDatabase, (mut coverage, indexes): Self::Rows) -> Result<Self::Frame> {
        if !observed.metadata_visible && matches!(coverage.state, SourceState::Empty | SourceState::Collected) {
            coverage = coverage.with_failure(Some(SourceFailure::missing(rights::DEFINITION)));
            coverage.state = SourceState::Partial;
            coverage.complete_scope = false;
        }
        let local = matches!(observed.owner, Identity::CatalogDatabase(_));
        let frame = MissingIndexFrame {
            target: observed.owner.target(),
            partition: observed.owner.partition()?,
            window: observed.window.clone(),
            local,
            coverage,
            indexes,
        };
        Ok(frame)
    }
}
