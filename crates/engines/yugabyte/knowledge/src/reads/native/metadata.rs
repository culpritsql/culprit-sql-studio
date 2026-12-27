use super::*;
use crate::probe::Identity;
use crate::reads::probe::{self, Probe};
use culprit_model::{DatabaseIdentity, plan::digest, time::canonical_time};
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition};
use std::borrow::Borrow;
/// The server and the session that a capture reads on. A poll knows only the identity of its server.
pub struct Metadata<Server = Probe> {
    pub probe: Server,
    pub node: String,
    pub backend: u64,
    pub database: DatabaseIdentity,
}
impl<Server: Borrow<Identity>> Metadata<Server> {
    fn server(&self) -> &Identity {
        self.probe.borrow()
    }
    pub fn activity_epoch(&self) -> Option<String> {
        let started = self.server().started.as_deref()?;
        canonical_time(started).ok()?;
        Some(digest(format!("{}|{}|{}|ysql-activity-v1", self.node, self.server().oid, started).as_bytes()))
    }
    pub fn same_activity_source(&self, other: &Self) -> bool {
        self.database == other.database
            && self.node == other.node
            && self.backend == other.backend
            && self.server().oid == other.server().oid
            && self.server().started == other.server().started
            && self.server().version == other.server().version
            && self.server().compatibility == other.server().compatibility
    }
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
            observed_from: canonical_time(&self.server().now).ok()?,
            observed_until: canonical_time(&after.server().now).ok()?,
            // Every node of a primary cluster writes, and one of a read replica doesn't. Nothing here says which it is.
            database_writable: None,
        };
        context.has_qualified_local_owner().then_some(context)
    }
}
impl Metadata {
    pub fn same_source(&self, other: &Self) -> bool {
        self.same_statement_counters(other)
            && self.backend == other.backend
            && self.probe.ash_requests == other.probe.ash_requests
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
/// Which server a poll reads, asked with one statement. It says less than `read`, and it costs less, too.
pub async fn activity(reader: &mut impl QueryRead, host: &str, port: u16) -> Result<Metadata<Identity>> {
    let row = one(reader, &crate::probe::identity_sql()).await?;
    let server = crate::probe::decode_identity(&row)?;
    let node = known_node(&server, crate::probe::decode_local_node(&row))?;
    of_session(server, node, &row, host, port)
}
pub async fn read(reader: &mut impl QueryRead, host: &str, port: u16) -> Result<Metadata> {
    let probe = probe::read_from(reader).await?;
    from_probe(reader, host, port, probe).await
}
pub async fn from_probe(reader: &mut impl QueryRead, host: &str, port: u16, probe: Probe) -> Result<Metadata> {
    let node = known_node(&probe, probe.node.clone())?;
    let row = one(reader, crate::probe::BACKEND_PID_SQL).await?;
    of_session(probe, node, &row, host, port)
}

/// A capture needs a node with a name and a start. Without them nobody could tell its next capture from another node's.
fn known_node(server: &Identity, node: Option<String>) -> Result<String> {
    let node = node.ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
    canonical_time(server.started.as_deref().ok_or_else(invalid)?)?;
    Ok(node)
}

fn of_session<Server: Borrow<Identity>>(
    probe: Server,
    node: String,
    session: &Row,
    host: &str,
    port: u16,
) -> Result<Metadata<Server>> {
    let backend = crate::probe::decode_backend_pid(session)?;
    let database = &probe.borrow().database;
    let database = DatabaseIdentity::server(culprit_yugabyte_portable::ID, database, host, port, None);
    Ok(Metadata { probe, node, backend, database })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::fixture::{Reader, probe};

    #[tokio::test]
    async fn an_action_is_bound_to_a_named_node_and_one_backend_through_completion() {
        let row = probe(&[("node", Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")), ("backend", Some("23"))]);
        let mut reader = Reader { replies: [Ok(vec![row.clone()]), Ok(vec![row])].into(), ..Reader::default() };
        let mut before = activity(&mut reader, "fixture.invalid", 5433).await.unwrap();
        let mut after = activity(&mut reader, "fixture.invalid", 5433).await.unwrap();
        after.backend = 24;
        assert!(before.completed_action_context(&after).is_none());
        after.backend = before.backend;
        assert!(before.completed_action_context(&after).is_some());
        before.node = "0".repeat(32);
        after.node.clone_from(&before.node);
        assert!(before.completed_action_context(&after).is_none());
    }
}
