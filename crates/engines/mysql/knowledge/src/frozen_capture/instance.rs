//! Bind the original native population before its per-read metadata is discarded.

use super::{GroupSessionsRead, InstanceCapture};
use crate::{
    capture_dataset::MysqlCaptureDataset, invalid, native_failures::error_log::MysqlErrorLogSnapshot, reads::Flavor,
    reads::sources, resource_discovery::InstanceRead, session_memory::SessionMemorySnapshot,
};
use crate::{
    galera::{MariadbGaleraMetadata, MariadbGaleraPoint},
    group_replication::{MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint},
    replication_trends::ReplicationCaptureScope,
    thread_pool::{MariadbThreadGroup, sessions},
};
use culprit_model::{Result, SharedResourceIdentity, StateSourceCoverage, coverage::SourcePart};
use culprit_protocol::captured_snapshot::population::SourcePopulation;
use culprit_protocol::{
    CollectionSubject, CollectionTarget, DatasetFields, NativeReadContext, SourcePartition, StateSnapshotDescription,
};

/// The host supplies only its dataset union. The native read determines the original
/// member, continuity boundary, source, clock and observed population.
pub struct InstanceHeader<D> {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub source: &'static str,
    pub snapshot: StateSnapshotDescription<DatasetFields<D>>,
}

impl<D: From<MysqlCaptureDataset> + PartialEq> InstanceHeader<D> {
    pub fn error_log(
        subject: &CollectionSubject,
        native: &MysqlErrorLogSnapshot,
        process_epoch: String,
        complete: bool,
    ) -> Result<Self> {
        if native.source != sources::NATIVE_FAILURES.name || !native.is_valid() {
            return Err(invalid());
        }
        let member = native.resource.as_ref().ok_or_else(invalid)?;
        let context = NativeReadContext {
            // Only a named run of a named server can open an incident.
            partition: SourcePartition::InstanceLocal { member: Some(member.clone()), epoch: Some(process_epoch) },
            ..mysql_target(member, &native.observed_from, &native.observed_until)?
        };
        let records = u32::try_from(native.observations.len()).map_err(|_| invalid())?;
        // Nothing but its limit ends this list early.
        let coverage = StateSourceCoverage::collected(native.source.clone(), records)
            .with_part((!complete).then_some(SourcePart::FirstRows { of: None }));
        Self::single_source(subject, InstanceRead::NativeFailures, context, coverage)
    }

    pub fn session_memory(
        subject: &CollectionSubject,
        native: &SessionMemorySnapshot,
        coverage: StateSourceCoverage,
    ) -> Result<Self> {
        if native.source != sources::SESSION_MEMORY.name
            || !native.is_valid()
            || coverage.source != native.source
            || coverage.records as usize != native.observations.len()
        {
            return Err(invalid());
        }
        let context = mysql_target(&native.resource, &native.observed_from, &native.observed_until)?;
        Self::single_source(subject, InstanceRead::SessionMemory, context, coverage)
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
        Ok(Self { target, partition, source: read.capture_source(), snapshot })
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

fn mysql_target(member: &SharedResourceIdentity, from: &str, until: &str) -> Result<NativeReadContext> {
    if !crate::instance::identifies(Flavor::Mysql, member) {
        return Err(invalid());
    }
    Ok(NativeReadContext {
        target: CollectionTarget::Shared(member.clone()),
        partition: SourcePartition::Target,
        observed_from: from.into(),
        observed_until: until.into(),
        database_writable: None,
    })
}

impl InstanceRead {
    fn capture_source(self) -> &'static str {
        match self {
            Self::NativeFailures => "mysql-error-log",
            Self::SessionMemory => "mysql-session-memory",
            Self::GroupReplication => crate::group_replication::MYSQL_GROUP_REPLICATION_SOURCE,
            Self::Galera => crate::galera::MARIADB_GALERA_SOURCE,
            Self::ThreadPool => crate::thread_pool::MARIADB_THREAD_POOL_GROUPS,
        }
    }
}
