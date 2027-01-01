//! Bind the original native population before its per-read metadata is discarded.

use super::{GroupSessionsRead, InstanceCapture};
use crate::{
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    galera::{MariadbGaleraMetadata, MariadbGaleraPoint},
    group_replication::{MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint},
    invalid,
    reads::{Flavor, InstanceRead, PointRead, RowsFrame},
    replication_trends::ReplicationCaptureScope,
    thread_pool::{MariadbThreadGroup, sessions},
};
use culprit_model::{Result, StateSourceCoverage};
use culprit_protocol::{
    CollectionSubject, CollectionTarget, DatasetFields, NativeReadContext, SourcePartition, StateSnapshotDescription,
    captured_snapshot::population::SourcePopulation,
};

/// The host supplies only its dataset union. The native read determines the original
/// member, continuity boundary, source, clock and observed population.
pub struct InstanceHeader<D> {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub source: &'static str,
    pub snapshot: StateSnapshotDescription<DatasetFields<D>>,
}

/// The rows of one read as facts, below their header.
pub type BoundRows<D, Row, Read, Focus> = (InstanceHeader<D>, Vec<MysqlFact<Row, Read, Focus>>);

impl<D: From<MysqlCaptureDataset> + PartialEq> InstanceHeader<D> {
    /// The rows of a point read.
    pub(crate) fn of_rows<R: PointRead, Row, Read, Focus>(
        subject: &CollectionSubject,
        frame: RowsFrame<R::Row>,
    ) -> Result<BoundRows<D, Row, Read, Focus>> {
        frame.is_whole::<R>().then_some(()).ok_or_else(invalid)?;
        let RowsFrame { owner, coverage, rows } = frame;
        let header = Self::single_source(subject, R::NAME, owner.context(), coverage)?;
        Ok((header, rows.into_iter().map(R::into_fact).collect()))
    }

    pub fn galera(
        subject: &CollectionSubject,
        owner: InstanceCapture,
        metadata: &MariadbGaleraMetadata,
        point: Option<&MariadbGaleraPoint>,
        coverage: StateSourceCoverage,
    ) -> Result<Self> {
        if coverage.records != u32::from(point.is_some()) {
            return Err(invalid());
        }
        let header = Self::single_source(subject, InstanceRead::Galera, owner.context(), coverage)?;
        let scope = ReplicationCaptureScope::Galera(metadata, header.snapshot.sources.first().ok_or_else(invalid)?);
        let context = header.replication_context(&scope)?;
        if point.is_some_and(|point| !scope.accepts_galera_point(&context, point)) {
            return Err(invalid());
        }
        Ok(header)
    }

    pub fn group_replication(
        subject: &CollectionSubject,
        owner: InstanceCapture,
        metadata: &MysqlGroupReplicationMetadata,
        points: &[MysqlGroupReplicationPoint],
        sources: Vec<StateSourceCoverage>,
    ) -> Result<Self> {
        let read = InstanceRead::GroupReplication;
        let context = owner.context();
        let snapshot = StateSnapshotDescription::of_rows(
            read.dataset(),
            [context.observed_from, context.observed_until],
            points.len(),
            sources,
        )?;
        let header = Self::new(subject, read, context.target, context.partition, snapshot)?;
        let scope = ReplicationCaptureScope::Group(metadata, &header.snapshot.sources);
        let context = header.replication_context(&scope)?;
        // The header fixes the total. Accounting for every row enforces each
        // source's independent limit regardless of row ordering.
        let mut population = SourcePopulation::new(&header.snapshot.sources).map_err(|_| invalid())?;
        for point in points {
            population.claim(point.source()).map_err(|_| invalid())?;
            if !scope.accepts_group_point(&context, point) {
                return Err(invalid());
            }
        }
        Ok(header)
    }

    fn replication_context(&self, scope: &ReplicationCaptureScope<'_>) -> Result<NativeReadContext> {
        scope
            .bind(
                &self.target,
                &self.partition,
                self.source,
                &culprit_model::SourceContinuity::Unverified,
                &self.snapshot,
            )
            .ok_or_else(invalid)
    }

    pub fn thread_pool(
        subject: &CollectionSubject,
        owner: InstanceCapture,
        groups: &[MariadbThreadGroup],
        coverage: StateSourceCoverage,
        running: Option<&GroupSessionsRead>,
    ) -> Result<Self> {
        let is_foreign =
            |read: &GroupSessionsRead| !sessions::matches_population(groups, &read.sessions, &read.coverage);
        if !crate::instance::identifies(Flavor::Mariadb, &owner.member)
            || !MariadbThreadGroup::matches_population(groups, &coverage)
            || running.is_some_and(is_foreign)
        {
            return Err(invalid());
        }
        let (read, context) = (InstanceRead::ThreadPool, owner.context());
        let rows = groups.len() + running.map_or(0, |read| read.sessions.len());
        let sources = [coverage].into_iter().chain(running.map(|read| read.coverage.clone())).collect();
        let at = [context.observed_from, context.observed_until];
        let snapshot = StateSnapshotDescription::of_rows(read.dataset(), at, rows, sources)?;
        Self::new(subject, read, context.target, context.partition, snapshot)
    }

    fn single_source(
        subject: &CollectionSubject,
        read: InstanceRead,
        context: NativeReadContext,
        coverage: StateSourceCoverage,
    ) -> Result<Self> {
        let snapshot = StateSnapshotDescription::single_source(read.dataset(), &context, coverage)?;
        Self::new(subject, read, context.target, context.partition, snapshot)
    }

    fn new(
        subject: &CollectionSubject,
        read: InstanceRead,
        target: CollectionTarget,
        partition: SourcePartition,
        snapshot: StateSnapshotDescription<DatasetFields<D>>,
    ) -> Result<Self> {
        if !subject.accepts(&target) || !partition.is_qualified_for(&target) {
            return Err(invalid());
        }
        Ok(Self { target, partition, source: read.capture(), snapshot })
    }
}

impl InstanceCapture {
    pub fn context(self) -> NativeReadContext {
        NativeReadContext {
            partition: SourcePartition::InstanceLocal {
                member: Some(self.member.clone()),
                epoch: Some(self.process_epoch),
            },
            target: CollectionTarget::Shared(self.member),
            observed_from: self.observed_from,
            observed_until: self.observed_until,
            database_writable: None,
        }
    }
}
