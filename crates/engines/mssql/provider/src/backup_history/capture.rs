//! Held-session backup history capture and its independent final metadata and ownership checks.
use crate::backup_history::{self, Authority, Metadata};
use crate::{
    SourceReadMetrics,
    read::{NativeRead, ReadError, invalid_data, source_failure, stops_remaining_reads},
};
use culprit_model::{ObservationBounds, Result, StateSourceCoverage};
use culprit_mssql_knowledge::backup_history::{
    BackupHistoryCoverage, BackupHistoryFrame, BackupRow, BackupWitness, MssqlBackupHistoryProfile, SOURCE,
};
use culprit_protocol::{CollectionStop, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;

pub(crate) struct BackupHistoryReader<R: NativeRead> {
    io: R,
    host: String,
    port: u16,
    limit: u32,
    original: Option<(Authority, BackupWitness)>,
}

impl<R: NativeRead> BackupHistoryReader<R> {
    pub(crate) fn new(io: R, host: String, port: u16, limit: u32) -> Self {
        Self { io, host, port, limit, original: None }
    }

    async fn read(
        &mut self,
        authority: &Authority,
        metadata: &Metadata,
        witness: &BackupWitness,
        limit: u32,
    ) -> Result<Vec<BackupRow>> {
        witness.require_layout()?;
        let admission = if authority.profile() == MssqlBackupHistoryProfile::AzureSqlDatabase {
            crate::resources::admit_resources(&mut self.io).await
        } else {
            crate::resources::admit_instance_resources(&mut self.io).await
        };
        admission.map_err(ReadError::into_error)?;
        backup_history::read(&mut self.io, authority, metadata, limit).await
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for BackupHistoryReader<R> {
    type Frame = BackupHistoryFrame;
    type Work = SourceReadMetrics;

    async fn observe(&mut self) -> Result<BackupHistoryFrame> {
        let authority = Authority::read(&mut self.io, &self.host, self.port).await?;
        let before = backup_history::metadata(&mut self.io, &authority).await?;
        let initial = before.witness(&authority, authority.at(), &before.observed_at)?;
        let limit = self.limit;
        let points = self.read(&authority, &before, &initial, limit).await;
        if let Err(error) = &points
            && stops_remaining_reads(error)
        {
            return Err(error.clone());
        }
        let after = backup_history::metadata(&mut self.io, &authority).await?;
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
            Err(error) => (Vec::new(), source_failure(SOURCE.into(), error)?),
        };
        self.original = Some((authority, completed));
        Ok(BackupHistoryFrame { context, scope: before.scope, coverage, records })
    }

    async fn verify(&mut self) -> Result<bool> {
        let (original, witness) = self.original.as_ref().ok_or_else(invalid_data)?;
        let after = original.recheck(&mut self.io, &self.host, self.port).await?;
        if !original.same_source(&after) || ObservationBounds::new(witness.observed_until(), after.at()).is_none() {
            return Ok(false);
        }
        let final_metadata = backup_history::metadata(&mut self.io, &after).await?;
        Ok(final_metadata
            .witness(&after, after.at(), &final_metadata.observed_at)
            .and_then(|checked| witness.recheck(&checked))
            .is_ok())
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
