//! Bound the native backup history and prove the same source still owns the captured frame.
use super::{Authority, Metadata};
use crate::backup_history::{
    BackupHistoryCoverage, BackupHistoryFrame, BackupRow, BackupWitness, MAX_ROWS, MssqlBackupHistoryProfile, SOURCE,
};
use crate::session::FrozenRequest;
use crate::session::Opening;
use crate::{
    row::invalid_data,
    session::{ReadError, SqlServerSession, source_failure, stops_remaining_reads},
};
use culprit_model::{ObservationBounds, Result, StateSourceCoverage};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext};

// Boxed/MI: first observed-platform1 +shared authority3, metadata before/after/final3,
// admission1 +history1 +final shared authority3. Azure uses its existing logical/physical owner instead.
const MAX_READER_QUERIES: u32 = 12;
const MAX_PAGE_BYTES: u32 = 256 * 1024;
const MAX_FRAME_BYTES: u32 = 512 * 1024;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_ROWS),
        page_rows: requested.page_rows.min(16),
        page_bytes: requested.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: requested.total_bytes.min(MAX_FRAME_BYTES),
        max_pages: requested.max_pages.min(MAX_ROWS),
        max_queries: requested.max_queries.min(MAX_READER_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

pub struct Capture {
    host: String,
    port: u16,
    limit: u32,
    original: Option<(Authority, BackupWitness)>,
}
impl Capture {
    async fn read(
        io: &mut impl SqlServerSession,
        authority: &Authority,
        metadata: &Metadata,
        witness: &BackupWitness,
        limit: u32,
    ) -> Result<Vec<BackupRow>> {
        witness.require_layout()?;
        let admission = if authority.profile() == MssqlBackupHistoryProfile::AzureSqlDatabase {
            crate::resources::reads::admission::admit_resources(io).await
        } else {
            crate::resources::reads::instance_admission::admit_instance_resources(io).await
        };
        admission.map_err(ReadError::into_error)?;
        super::read(io, authority, metadata, limit).await
    }
}

/// The recorded backups of the selected database.
#[derive(Clone, Copy)]
pub struct BackupHistoryRequest;

impl FrozenRequest for BackupHistoryRequest {
    type Capture = Capture;
    fn capture(self, Opening { budget, host, port, .. }: Opening) -> Result<Capture> {
        Ok(Capture { host, port, limit: budget.max_snapshot_rows, original: None })
    }
}

#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = BackupHistoryFrame;

    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<BackupHistoryFrame> {
        self.original = None;
        let authority = Authority::read(io, &self.host, self.port).await?;
        let before = super::metadata(io, &authority).await?;
        let initial = before.witness(&authority, authority.at(), &before.observed_at)?;
        let limit = self.limit;
        let points = Self::read(io, &authority, &before, &initial, limit).await;
        if let Err(error) = &points
            && stops_remaining_reads(error)
        {
            return Err(error.clone());
        }
        let after = super::metadata(io, &authority).await?;
        initial.recheck(&after.witness(&authority, &before.observed_at, &after.observed_at)?)?;
        let completed = before.witness(&authority, authority.at(), &after.observed_at)?;
        let context = NativeReadContext {
            target: authority.database().into(),
            partition: authority.partition()?,
            observed_from: authority.at().into(),
            observed_until: after.observed_at,
            database_writable: Some(authority.writable()?),
        };
        if !before.scope.matches_context(&context) {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let (records, coverage) = match points {
            Ok(points) => {
                // Validate the complete returned roster, including lookahead, before retaining a bounded prefix.
                let retained = completed.retained_prefix(&points, limit)?.len();
                let overflow = points.len() > retained;
                let records = points
                    .into_iter()
                    .take(retained)
                    .enumerate()
                    .map(|(position, point)| completed.into_original(point, &before.scope, position as u32 + 1))
                    .collect::<Result<Vec<_>>>()?;
                let mut coverage = StateSourceCoverage::observed(SOURCE.into(), records.len() as u32, false);
                if overflow {
                    coverage.stopped = Some(CollectionStop::RowLimit);
                }
                (records, coverage)
            }
            Err(error) => (Vec::new(), source_failure(SOURCE.into(), error, crate::rights::BACKUP_HISTORY)?),
        };
        self.original = Some((authority, completed));
        Ok(BackupHistoryFrame { context, scope: before.scope, coverage, records })
    }

    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let (original, witness) = self.original.as_ref().ok_or_else(invalid_data)?;
        let after = original.recheck(io, &self.host, self.port).await?;
        if !original.same_source(&after) || ObservationBounds::new(witness.observed_until(), after.at()).is_none() {
            return Ok(false);
        }
        let final_metadata = super::metadata(io, &after).await?;
        Ok(final_metadata
            .witness(&after, after.at(), &final_metadata.observed_at)
            .and_then(|checked| witness.recheck(&checked))
            .is_ok())
    }
}
