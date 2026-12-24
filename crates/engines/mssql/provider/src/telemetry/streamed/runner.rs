//! Keep stream delivery and measurement on the session that described the source.
use crate::read::{NativeStreamRead, ReadError, invalid_data};
use culprit_model::Result;
use culprit_mssql_knowledge::session::StreamDeclaration;
use culprit_protocol::{SnapshotRecheck, SourceShutdown};
use culprit_read::{NativePagedCapture, ReadBatch};
use std::{convert::Infallible, time::Instant};
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Pending,
    Described,
    Active,
    BetweenStatements,
    NotApplicable,
    Drained,
    Retired,
}
pub(super) struct StreamReader<R, D> {
    pub(super) io: R,
    declaration: D,
    stage: Stage,
    began: Instant,
}
impl<R, D> StreamReader<R, D> {
    pub(super) fn bind(io: R, declaration: D) -> Self {
        Self { io, declaration, stage: Stage::Pending, began: Instant::now() }
    }
}
#[async_trait::async_trait]
impl<R: NativeStreamRead, D: StreamDeclaration> NativePagedCapture for StreamReader<R, D> {
    type Header = D::Header;
    type Row = D::Row;
    type Settings = Infallible;
    type Work = crate::SourceReadMetrics;
    async fn describe(&mut self) -> Result<Self::Header> {
        if !matches!(self.stage, Stage::Pending | Stage::Described) {
            return Err(invalid_data());
        }
        // Retire before every fallible await. A dropped future cannot advance the cursor or reuse a layout.
        self.stage = Stage::Retired;
        let header = self.declaration.describe(&mut self.io).await?;
        self.stage = Stage::Described;
        Ok(header)
    }
    async fn begin(&mut self) -> Result<()> {
        if self.stage != Stage::Described {
            return Err(invalid_data());
        }
        self.stage = Stage::Retired;
        self.stage = if let Some(query) = self.declaration.begin(&mut self.io).await? {
            self.began = Instant::now();
            self.io.begin_read(query).await.map_err(ReadError::into_error)?;
            Stage::Active
        } else {
            Stage::NotApplicable
        };
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<D::Row>> {
        loop {
            if self.stage == Stage::BetweenStatements {
                self.stage = Stage::Described;
                self.begin().await?;
                if self.stage != Stage::Active {
                    self.stage = Stage::Retired;
                    return Err(invalid_data());
                }
            }
            match self.stage {
                Stage::NotApplicable => {
                    self.stage = Stage::Drained;
                    return Ok(ReadBatch { rows: vec![], complete: true });
                }
                Stage::Active => self.stage = Stage::Retired,
                _ => return Err(invalid_data()),
            }
            let batch = self.io.next_batch().await.map_err(ReadError::into_error)?;
            let rows = self.declaration.decode(&batch.rows)?;
            self.stage = if !batch.complete {
                Stage::Active
            } else if self.declaration.advance(self.began.elapsed()) {
                Stage::BetweenStatements
            } else {
                Stage::Drained
            };
            let complete = self.stage == Stage::Drained;
            // A batch whose rows were all left out has nothing to hand over, and neither has the empty end of a
            // statement that another one follows. The receiver takes such a batch for a broken read, so go on.
            let nothing_sent = batch.rows.is_empty() && !batch.complete;
            if complete || !rows.is_empty() || nothing_sent {
                return Ok(ReadBatch { rows, complete });
            }
        }
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        if self.stage != Stage::Drained {
            return Err(invalid_data());
        }
        self.stage = Stage::Retired;
        let evidence = self.declaration.recheck(&mut self.io).await?;
        if evidence.unchanged {
            self.io.finish_measurement().await.map_err(ReadError::into_error)?;
        }
        Ok(evidence)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<crate::SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.stage = Stage::Retired;
        self.io.close().await
    }
}
