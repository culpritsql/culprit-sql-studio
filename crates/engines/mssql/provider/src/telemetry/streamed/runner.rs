//! Keep stream delivery and measurement on the session that described the source.
use crate::read::{NativeStreamRead, ReadError, invalid_data, steps::Steps};
use culprit_model::{
    Result,
    error::{ReadStep, StoppedRead},
};
use culprit_mssql_knowledge::session::{StreamDeclaration, StreamTime};
use culprit_protocol::{SnapshotRecheck, SourceShutdown};
use culprit_read::{NativePagedCapture, ReadBatch};
use std::{
    convert::Infallible,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Pending,
    Described,
    Active,
    /// The server rests so long before the next one.
    BetweenStatements(Duration),
    NotApplicable,
    Drained,
    Retired,
}
pub(super) struct StreamReader<R, D> {
    pub(super) io: R,
    declaration: D,
    stage: Stage,
    /// When the capture began, and its latest statement.
    opened: Instant,
    began: Instant,
    steps: Steps,
}
impl<R, D> StreamReader<R, D> {
    pub(super) fn bind(io: R, declaration: D) -> Self {
        Self {
            io,
            declaration,
            stage: Stage::Pending,
            opened: Instant::now(),
            began: Instant::now(),
            steps: Steps::default(),
        }
    }
}
impl<R: NativeStreamRead, D: StreamDeclaration> StreamReader<R, D> {
    async fn read_header(&mut self) -> Result<D::Header> {
        if !matches!(self.stage, Stage::Pending | Stage::Described) {
            return Err(invalid_data());
        }
        // Retire before every fallible await. A dropped future cannot advance the cursor or reuse a layout.
        self.stage = Stage::Retired;
        self.opened = Instant::now();
        self.steps.begin(ReadStep::Describe);
        let header = self.declaration.describe(&mut self.io).await?;
        self.steps.complete();
        self.stage = Stage::Described;
        Ok(header)
    }
    async fn begin_page(&mut self) -> Result<()> {
        if self.stage != Stage::Described {
            return Err(invalid_data());
        }
        self.stage = Stage::Retired;
        self.steps.begin(ReadStep::Page);
        self.stage = if let Some(query) = self.declaration.begin(&mut self.io).await? {
            self.began = Instant::now();
            self.io.begin_read(query).await.map_err(ReadError::into_error)?;
            Stage::Active
        } else {
            Stage::NotApplicable
        };
        Ok(())
    }
    async fn read_batch(&mut self) -> Result<ReadBatch<D::Row>> {
        loop {
            if let Stage::BetweenStatements(pause) = self.stage {
                tokio::time::sleep(pause).await;
                self.stage = Stage::Described;
                // A declaration that has nothing more to ask ends the capture with the rows that it has.
                self.begin_page().await?;
            }
            match self.stage {
                Stage::NotApplicable => {
                    self.steps.complete();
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
            } else {
                self.steps.complete();
                let time = StreamTime { statement: self.began.elapsed(), capture: self.opened.elapsed() };
                self.declaration.advance(time).map_or(Stage::Drained, Stage::BetweenStatements)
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
    async fn check_again(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        if self.stage != Stage::Drained {
            return Err(invalid_data());
        }
        self.stage = Stage::Retired;
        self.steps.begin(ReadStep::Recheck);
        let evidence = self.declaration.recheck(&mut self.io).await?;
        if evidence.unchanged {
            self.io.finish_measurement().await.map_err(ReadError::into_error)?;
        }
        self.steps.complete();
        Ok(evidence)
    }
}
#[async_trait::async_trait]
impl<R: NativeStreamRead, D: StreamDeclaration> NativePagedCapture for StreamReader<R, D> {
    type Header = D::Header;
    type Row = D::Row;
    type Settings = Infallible;
    type Work = crate::SourceReadMetrics;
    async fn describe(&mut self) -> Result<Self::Header> {
        let header = self.read_header().await;
        self.steps.ended(header)
    }
    async fn begin(&mut self) -> Result<()> {
        let begun = self.begin_page().await;
        self.steps.ended(begun)
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<D::Row>> {
        let batch = self.read_batch().await;
        self.steps.ended(batch)
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        let evidence = self.check_again().await;
        self.steps.ended(evidence)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<crate::SourceReadMetrics> {
        self.io.source_metrics()
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        Some(self.steps.stopped_read(self.io.session_end()))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.stage = Stage::Retired;
        self.steps.stop();
        self.io.close().await
    }
}
