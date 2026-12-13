//! Bind the original native population before its per-read metadata is discarded.

use crate::{
    capture_dataset::MysqlCaptureDataset, invalid, native_failures::error_log::MysqlErrorLogSnapshot, reads::Flavor,
    reads::sources, resource_discovery::InstanceRead, session_memory::SessionMemorySnapshot,
};
use culprit_model::{Result, SharedResourceIdentity, StateSourceCoverage};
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

impl<D: From<MysqlCaptureDataset>> InstanceHeader<D> {
    pub fn error_log(subject: &CollectionSubject, native: &MysqlErrorLogSnapshot, complete: bool) -> Result<Self> {
        if native.source != sources::NATIVE_FAILURES.name || !native.is_valid() {
            return Err(invalid());
        }
        let context =
            mysql_target(native.resource.as_ref().ok_or_else(invalid)?, &native.observed_from, &native.observed_until)?;
        let records = u32::try_from(native.observations.len()).map_err(|_| invalid())?;
        let coverage = StateSourceCoverage::observed(native.source.clone(), records, complete);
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

    fn single_source(
        subject: &CollectionSubject,
        read: InstanceRead,
        context: NativeReadContext,
        coverage: StateSourceCoverage,
    ) -> Result<Self> {
        let snapshot = StateSnapshotDescription::single_source(read.dataset(), &context, coverage)?;
        if !subject.accepts(&context.target) {
            return Err(invalid());
        }
        Ok(Self { target: context.target, partition: context.partition, source: read.capture_source(), snapshot })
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
