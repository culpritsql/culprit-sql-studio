//! Thin native recipes over the shared snapshot lifecycle. No archive, scheduler or destination ownership.
mod activity;
mod blocking;
#[cfg(feature = "native-test-support")]
pub use blocking::{RowHolder, acquire_blocking_fixture, acquire_row_lock_fixture};
mod database;
use culprit_mysql_knowledge::reads::capture::{
    database::ScheduledEvents, events::DeadlockHistory, replica_writers::ReplicaWritersRead,
    runtime_distributions::RuntimeDistributions,
};
#[cfg(test)]
use culprit_mysql_knowledge::reads::capture::{events, runtime_distributions};
mod instance;
#[cfg(test)]
mod lower_case_names;
#[cfg(test)]
mod native_tests;
use culprit_mysql_knowledge::reads::capture::activity::EarlierPolls;
use culprit_mysql_knowledge::reads::capture::paged::{EarlierDigests, PagedRead};
mod resources;
#[cfg(test)]
mod settings_profile;
mod snapshot_io;
#[cfg(test)]
use crate::native;
use crate::{
    connect::{Connector, Scope},
    read::ReadSession,
    rows::Rec,
};
use culprit_model::Result;
#[cfg(test)]
use culprit_model::{Error, ErrorCode};
use culprit_mysql_knowledge::paged_capture::{
    MysqlPagedHeader, MysqlSettingsFrame, MysqlSnapshotKind, MysqlSnapshotRow,
};
use culprit_protocol::{CollectionBudget, SourceShutdown, list_parts::Took, read_metrics::ClientReadMetrics};
#[cfg(test)]
use culprit_protocol::{CollectionStop, SnapshotScope};
use culprit_protocol::{SnapshotRecheck, SnapshotRecord};
use culprit_read::{NativePagedCapture, ReadBatch};
use std::sync::Arc;
use tokio::time::Instant;

pub type FrozenReader = Box<
    dyn culprit_read::NativeFrozenCapture<
            Frame = culprit_mysql_knowledge::frozen_capture::FrozenCapture,
            Work = culprit_protocol::read_metrics::ClientReadMetrics,
        >,
>;

pub type PagedReader = Box<
    dyn NativePagedCapture<
            Header = MysqlPagedHeader,
            Row = SnapshotRecord<MysqlSnapshotRow>,
            Settings = MysqlSettingsFrame,
            Work = ClientReadMetrics,
        >,
>;

pub enum MysqlNativeSource {
    Frozen(FrozenReader),
    Paged(PagedReader),
}

pub(crate) fn open_capture(
    connector: Arc<Connector>,
    selection: culprit_mysql_knowledge::read_request::CaptureSelection,
    budget: &CollectionBudget,
    remembered: Remembered,
) -> Result<MysqlNativeSource> {
    use culprit_mysql_knowledge::read_request::CaptureSelection;

    selection.validate_target(connector.target())?;
    let reader = match selection {
        CaptureSelection::Activity => activity::native_source(connector, budget, remembered.polls),
        CaptureSelection::DeadlockHistory { from, until } => {
            database::source(connector, DeadlockHistory { from, until }, budget)
        }
        CaptureSelection::Blocking(request) => blocking::native_source(connector, *request, budget),
        CaptureSelection::CurrentRequestWork(request) => crate::progress::native_source(connector, *request, budget),
        CaptureSelection::RuntimeDistributions => database::source(connector, RuntimeDistributions, budget),
        CaptureSelection::Jobs => database::source(connector, ScheduledEvents, budget),
        CaptureSelection::GroupMemberLog(read) => database::source(connector, *read, budget),
        CaptureSelection::ReplicaWriters => database::source(connector, ReplicaWritersRead, budget),
        CaptureSelection::ConflictLosers(read) => database::source(connector, *read, budget),
        CaptureSelection::Instance { identity, read } => instance::source(connector, identity, read, budget),
        CaptureSelection::Paged(kind) => {
            return Ok(MysqlNativeSource::Paged(paged_native_source(connector, kind, budget, remembered.digests)));
        }
    };
    Ok(MysqlNativeSource::Frozen(reader))
}

fn paged_native_source(
    connector: Arc<Connector>,
    kind: MysqlSnapshotKind,
    budget: &CollectionBudget,
    last: LastDigests,
) -> PagedReader {
    Box::new(MysqlSnapshotReader {
        io: ReadSession::new(connector.clone(), budget.clone(), Scope::Server),
        connector,
        read: PagedRead::new(kind, budget).after(last.get()),
        last,
        began: Instant::now(),
        page_rows: budget.page_rows as usize,
        held: None,
    })
}

pub(crate) use resources::discover;

/// What the reads of one provider leave for the next ones.
#[derive(Clone, Default)]
pub(crate) struct Remembered {
    digests: LastDigests,
    polls: LastPolls,
}

type LastPolls = culprit_read::LastRead<EarlierPolls>;

/// The last complete read of the statement counters. Without one a read lists every digest.
pub(crate) type LastDigests = culprit_read::LastRead<EarlierDigests>;

struct MysqlSnapshotReader<R = ReadSession> {
    io: R,
    connector: Arc<Connector>,
    read: PagedRead,
    last: LastDigests,
    /// When it sent its last statement.
    began: Instant,
    page_rows: usize,
    /// What the last page had no room for. An index is complete only with the first column of the next one, so the end of the
    /// list completes one more than its last page has rows.
    held: Option<ReadBatch<SnapshotRecord<MysqlSnapshotRow>>>,
}
impl<R: snapshot_io::SnapshotIo> MysqlSnapshotReader<R> {
    fn took(&self) -> Took {
        Took { statement: self.began.elapsed(), read: self.io.elapsed() }
    }
    fn check_held_profile(&self) -> Result<()> {
        self.connector.check_profile()?;
        let generation = self.io.snapshot_generation();
        self.read.check_generation(generation)?;
        if let Some(profile) = self.connector.profile() {
            profile.guard.check_connection(generation)?;
        }
        Ok(())
    }
}
#[async_trait::async_trait]
impl<R: snapshot_io::SnapshotIo> NativePagedCapture for MysqlSnapshotReader<R> {
    type Header = MysqlPagedHeader;
    type Row = SnapshotRecord<MysqlSnapshotRow>;
    type Settings = MysqlSettingsFrame;
    type Work = ClientReadMetrics;

    fn check_lifetime(&self) -> Result<()> {
        self.check_held_profile()
    }
    async fn describe(&mut self) -> Result<MysqlPagedHeader> {
        self.check_held_profile()?;
        let header = self.read.describe(&mut self.io, self.connector.as_ref()).await?;
        self.check_held_profile()?;
        Ok(header)
    }
    async fn begin(&mut self) -> Result<()> {
        self.check_held_profile()?;
        self.read.begin()
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>> {
        if let Some(held) = self.held.take() {
            self.check_held_profile()?;
            return Ok(held);
        }
        loop {
            self.check_held_profile()?;
            if let Some(statement) = self.read.next_statement()? {
                tokio::time::sleep(statement.pause).await;
                self.began = Instant::now();
                self.io.begin_stream(&statement.sql, statement.parameters, statement.row_limit).await?;
                self.check_held_profile()?;
            }
            let batch = match self.io.next_batch().await {
                Ok(batch) => batch,
                Err(error) => {
                    let complete = self.read.finish_stream(Err(error), self.took())?;
                    self.check_held_profile()?;
                    if complete {
                        return Ok(ReadBatch { rows: vec![], complete });
                    }
                    continue;
                }
            };
            self.check_held_profile()?;
            let mut rows = self.read.decode(batch.rows, batch.complete, self.connector.owner.grammar())?;
            let complete = batch.complete && self.read.finish_stream(Ok(()), self.took())?;
            if rows.is_empty() && !complete {
                continue;
            }
            if rows.len() > self.page_rows {
                self.held = Some(ReadBatch { rows: rows.split_off(self.page_rows), complete });
                return Ok(ReadBatch { rows, complete: false });
            }
            return Ok(ReadBatch { rows, complete });
        }
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Self::Settings>> {
        self.check_held_profile()?;
        let verified = self.read.recheck(&mut self.io, self.connector.as_ref()).await?;
        self.check_held_profile()?;
        // Until a read is complete, the next one compares itself with the one before.
        if verified.unchanged
            && let Some(read) = self.read.remembered()
        {
            self.last.set(read);
        }
        Ok(verified)
    }
    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.read_metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.io.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
