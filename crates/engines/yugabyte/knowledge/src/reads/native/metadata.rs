use super::*;
use crate::own_node::{self, OwnNode, UNNAMED};
use crate::probe::{Identity, KnownServer, Probe};
use culprit_model::{DatabaseIdentity, plan::digest, time::canonical_time};
use culprit_protocol::{NativeReadContext, SourcePartition};
use std::borrow::Borrow;
/// The server and the session that a capture reads on. A poll and a list know only the identity of their server.
pub struct Metadata<Server = Probe> {
    pub probe: Server,
    /// [`UNNAMED`] if the server doesn't show which node it is.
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
        // An older release can show its name for the first time after a read. The same session never moves to another node.
        self.same_server(other) && self.backend == other.backend && !own_node::are_two(&self.node, &other.node)
    }
    /// A server that started at the same microsecond.
    fn same_server(&self, other: &Self) -> bool {
        self.database == other.database
            && self.server().oid == other.server().oid
            && self.server().started == other.server().started
            && self.server().version == other.server().version
            && self.server().compatibility == other.server().compatibility
    }
    /// For a read that is about one node, so it needs its name.
    pub fn named(&self) -> Result<&Self> {
        if self.node == UNNAMED { Err(own_node::hidden().into_error()) } else { Ok(self) }
    }
    pub fn completed_action_context(&self, after: &Self) -> Option<NativeReadContext> {
        if !self.same_activity_source(after) || self.node == UNNAMED {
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
impl<Server: KnownServer> Metadata<Server> {
    pub fn same_source(&self, other: &Self) -> bool {
        self.same_activity_source(other) && self.probe.sees_the_same(&other.probe)
    }
}
impl Metadata {
    /// Whether the counters of the later read continue those of the earlier one. Each node counts for itself, also behind an
    /// address that leads to another node each time.
    pub fn same_statement_counters(&self, other: &Self) -> bool {
        self.same_server(other) && self.node == other.node && self.probe.same_instruments(&other.probe)
    }
}
/// Which server a poll or a list reads, asked with one statement. It says less than `read`, and it costs less, too.
pub async fn identity(reader: &mut impl QueryRead, host: &str, port: u16) -> Result<Metadata<Identity>> {
    let own = OwnNode::of_login(reader.server_version().await?.as_deref());
    let row = one(reader, &crate::probe::identity_sql(own)).await?;
    let server = crate::probe::decode_identity(&row)?;
    of_session(server, crate::probe::decode_local_node(&row), &row, host, port)
}
/// Which instruments this server has, asked by itself.
pub async fn with_instruments(reader: &mut impl QueryRead, server: Metadata<Identity>) -> Result<Metadata> {
    let Metadata { probe, node, backend, database } = server;
    let row = one(reader, &crate::probe::instruments_sql()).await?;
    let named = (node != UNNAMED).then(|| node.clone());
    let probe = crate::probe::decode_instruments(&row, probe, named)?;
    Ok(Metadata { probe, node, backend, database })
}
/// Both questions. They stay apart, because a busy node needs long to plan one statement with all these catalogs.
pub async fn read(reader: &mut impl QueryRead, host: &str, port: u16) -> Result<Metadata> {
    let server = identity(reader, host, port).await?;
    with_instruments(reader, server).await
}
/// For a session that has asked the whole probe already.
pub async fn from_probe(reader: &mut impl QueryRead, host: &str, port: u16, probe: Probe) -> Result<Metadata> {
    let node = probe.node.clone();
    let row = one(reader, crate::probe::BACKEND_PID_SQL).await?;
    of_session(probe, node, &row, host, port)
}

fn of_session<Server: Borrow<Identity>>(
    probe: Server,
    node: Option<String>,
    session: &Row,
    host: &str,
    port: u16,
) -> Result<Metadata<Server>> {
    // Two nodes without a name are only told apart by their start.
    canonical_time(probe.borrow().started.as_deref().ok_or_else(invalid)?)?;
    let node = node.unwrap_or_else(|| UNNAMED.into());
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
        let mut before = identity(&mut reader, "fixture.invalid", 5433).await.unwrap();
        let mut after = identity(&mut reader, "fixture.invalid", 5433).await.unwrap();
        after.backend = 24;
        assert!(before.completed_action_context(&after).is_none());
        after.backend = before.backend;
        assert!(before.completed_action_context(&after).is_some());
        before.node = "0".repeat(32);
        after.node.clone_from(&before.node);
        assert!(before.completed_action_context(&after).is_none());
    }

    #[tokio::test]
    async fn a_poll_goes_on_without_the_name_of_its_node_and_a_capture_of_one_node_says_what_is_missing() {
        let answer = |node| Ok(vec![probe(&[("node", node), ("backend", Some("23"))])]);
        let name = Some("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        for (first, last) in [(None, None), (None, name), (name, None)] {
            let login = Some("15.12-YB-2025.2.9.1-b0".into());
            let mut reader = Reader { replies: [answer(first), answer(last)].into(), login, ..Reader::default() };
            let before = identity(&mut reader, "fixture.invalid", 5433).await.unwrap();
            let after = identity(&mut reader, "fixture.invalid", 5433).await.unwrap();
            assert!(before.same_activity_source(&after), "the same session on the same server");
            assert_eq!(before.completed_action_context(&after).is_some(), first.is_some());
            assert!(reader.calls.iter().all(|sql| !sql.contains("yb_get_local_tserver_uuid")), "{:?}", reader.calls);
            if first.is_none() {
                let refused = before.named().err().unwrap();
                assert_eq!(refused.diagnostic().unwrap().refusal, Some(own_node::hidden()));
            }
        }
        let another = probe(&[("node", Some(crate::reads::fixture::OTHER_NODE)), ("backend", Some("23"))]);
        let mut reader = Reader { replies: [answer(name), Ok(vec![another])].into(), ..Reader::default() };
        let before = identity(&mut reader, "fixture.invalid", 5433).await.unwrap();
        let after = identity(&mut reader, "fixture.invalid", 5433).await.unwrap();
        assert!(!before.same_activity_source(&after));
        assert!(reader.calls.iter().all(|sql| sql.contains("yb_get_local_tserver_uuid()")));
    }
}
