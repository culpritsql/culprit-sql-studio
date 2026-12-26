use super::*;
use crate::reads::probe::{self, Probe};
use culprit_model::{DatabaseIdentity, plan::digest, time::canonical_time};
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition};
pub struct Metadata {
    pub probe: Probe,
    pub node: String,
    pub backend: u64,
    pub database: DatabaseIdentity,
}
impl Metadata {
    pub fn activity_epoch(&self) -> Option<String> {
        let started = self.probe.started.as_deref()?;
        canonical_time(started).ok()?;
        Some(digest(format!("{}|{}|{}|ysql-activity-v1", self.node, self.probe.oid, started).as_bytes()))
    }
    pub fn same_activity_source(&self, other: &Self) -> bool {
        self.database == other.database
            && self.node == other.node
            && self.backend == other.backend
            && self.probe.oid == other.probe.oid
            && self.probe.started == other.probe.started
            && self.probe.version == other.probe.version
            && self.probe.compatibility == other.probe.compatibility
    }
    pub fn same_source(&self, other: &Self) -> bool {
        self.same_statement_counters(other)
            && self.backend == other.backend
            && self.probe.ash_request_ids == other.probe.ash_request_ids
            && self.probe.global == other.probe.global
    }
    /// Whether the counters of the later read continue those of the earlier one. Each node counts for itself, also behind an
    /// address that leads to another node each time.
    pub fn same_statement_counters(&self, other: &Self) -> bool {
        self.database == other.database
            && self.node == other.node
            && self.probe.oid == other.probe.oid
            && self.probe.started == other.probe.started
            && self.probe.version == other.probe.version
            && self.probe.compatibility == other.probe.compatibility
            && self.probe.statement_role == other.probe.statement_role
            && self.probe.statement_schema == other.probe.statement_schema
            && self.probe.statement_info == other.probe.statement_info
            && self.probe.metrics == other.probe.metrics
            && self.probe.rpc_metrics == other.probe.rpc_metrics
    }
}
pub async fn read(reader: &mut impl QueryRead, host: &str, port: u16) -> Result<Metadata> {
    let probe = probe::read_from(reader).await?;
    from_probe(reader, host, port, probe).await
}
pub async fn from_probe(reader: &mut impl QueryRead, host: &str, port: u16, probe: Probe) -> Result<Metadata> {
    let node = probe.node.clone().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
    canonical_time(probe.started.as_deref().ok_or_else(invalid)?)?;
    let row = one(reader, crate::probe::BACKEND_PID_SQL).await?;
    let backend = crate::probe::decode_backend_pid(&row)?;
    Ok(Metadata {
        database: DatabaseIdentity::server(culprit_yugabyte_portable::ID, &probe.database, host, port, None),
        probe,
        node,
        backend,
    })
}

impl Metadata {
    pub fn completed_action_context(&self, after: &Self) -> Option<NativeReadContext> {
        if !self.same_activity_source(after) || self.node.bytes().all(|byte| byte == b'0') {
            return None;
        }
        let context = NativeReadContext {
            target: self.database.clone().into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(crate::statements::node_member(&self.node)?),
                epoch: Some(self.activity_epoch()?),
            },
            observed_from: canonical_time(&self.probe.now).ok()?,
            observed_until: canonical_time(&after.probe.now).ok()?,
            database_writable: None,
        };
        context.has_qualified_local_owner().then_some(context)
    }
}
