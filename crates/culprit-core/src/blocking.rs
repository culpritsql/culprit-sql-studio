//! Blocking chains: who holds the locks everyone else waits for, why, and what to do about it. A pure function of the
//! sessions Live already reads plus the lock each waiter wants, so Live, the CLI and MCP tell the same story.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_model::{format, t};
use culprit_protocol::Session;
mod activity;
mod metadata_queue;
mod native_lock;
mod native_output;
mod output_retention;
pub use activity::analyze_activity_in;
pub use metadata_queue::{
    MetadataQueueCandidate, MetadataQueueCascade, MetadataQueueEvidence, MetadataQueueResource, metadata_queue,
};
pub use native_lock::{
    MssqlBlockingSessionPoint, MssqlLockTransaction, MssqlObjectLockAvailability, MssqlObjectLockBlocker,
    MssqlObjectLockMode, MssqlObjectLockPoint, MssqlObjectLockResource, MssqlObjectLockWaitEdge,
    MysqlMetadataLockAvailability, MysqlMetadataLockOrigin, MysqlMetadataLockPoint, MysqlMetadataLockResource,
    MysqlMetadataLockTicket, MysqlMetadataTransactionEvent, NativeLockEvidence, PostgresRelationLockMode,
    PostgresRelationLockTag,
};
pub use output_retention::{
    OutputBlockingCase, OutputBlockingDependency, OutputBlockingEvidence, output_blocking, output_blocking_in,
};

pub type LockWait = culprit_protocol::activity::LockWait<NativeLockEvidence>;

use culprit_protocol::blocking::HeadKind;

/// One blocked session (or the head) and who waits behind it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct BlockNode {
    /// Stable graph identity for algorithms and consumer keys. `session` is display data and is not unique across
    /// unresolved/known generations or session/transaction owner roles in one retained frame.
    pub key: String,
    pub session: String,
    /// Native session/transaction relationship when this graph comes from a typed retained Activity frame.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub owner: Option<culprit_protocol::ActivityWaitOwner>,
    /// The captured session context qualified for this node. Hidden, repeated or known-unqualified identities
    /// retain their topology without borrowing SQL, client details or action eligibility from an independent row.
    pub context: Option<Session>,
    /// The lock this session waits for; `None` for the head.
    pub lock: Option<LockWait>,
    /// That lock in words: "an update lock on shop.orders".
    pub waits_for: Option<String>,
    pub children: Vec<BlockNode>,
}

/// Everyone waiting, directly or through others, on one head blocker.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct BlockingChain {
    pub head: String,
    pub head_kind: HeadKind,
    /// How long the head has been idle (idle heads) or running (running heads).
    pub head_ms: Option<f64>,
    /// Age of the head's open transaction.
    pub transaction_ms: Option<f64>,
    /// Distinct session identities waiting behind the head, directly or through others.
    pub waiters: u32,
    pub longest_wait_ms: Option<f64>,
    /// The wait most of the head's direct waiters report, e.g. `LCK_M_X` or `Lock: transactionid`.
    pub wait_type: Option<String>,
    /// The lock most of the head's direct waiters want.
    pub lock: Option<LockWait>,
    /// One sentence: who, for how long, how many wait, on what.
    pub headline: String,
    /// What this kind of head usually means and what to do, in plain language.
    pub advice: String,
    pub tree: BlockNode,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct Blocking {
    /// Biggest chain first.
    pub chains: Vec<BlockingChain>,
    /// Distinct session identities waiting on another session, across all chains.
    pub waiting: u32,
}

impl From<culprit_protocol::blocking::BlockNodeData<NativeLockEvidence>> for BlockNode {
    fn from(node: culprit_protocol::blocking::BlockNodeData<NativeLockEvidence>) -> Self {
        Self {
            key: node.key,
            session: node.session,
            owner: node.owner,
            context: node.context,
            lock: node.lock,
            waits_for: node.waits_for,
            children: node.children.into_iter().map(Self::from).collect(),
        }
    }
}

impl From<BlockNode> for culprit_protocol::blocking::BlockNodeData<NativeLockEvidence> {
    fn from(node: BlockNode) -> Self {
        Self {
            key: node.key,
            session: node.session,
            owner: node.owner,
            context: node.context,
            lock: node.lock,
            waits_for: node.waits_for,
            children: node.children.into_iter().map(Self::from).collect(),
        }
    }
}

impl From<culprit_protocol::blocking::BlockingChainData<NativeLockEvidence>> for BlockingChain {
    fn from(chain: culprit_protocol::blocking::BlockingChainData<NativeLockEvidence>) -> Self {
        Self {
            head: chain.head,
            head_kind: chain.head_kind,
            head_ms: chain.head_ms,
            transaction_ms: chain.transaction_ms,
            waiters: chain.waiters,
            longest_wait_ms: chain.longest_wait_ms,
            wait_type: chain.wait_type,
            lock: chain.lock,
            headline: chain.headline,
            advice: chain.advice,
            tree: chain.tree.into(),
        }
    }
}

impl From<culprit_protocol::blocking::BlockingGraph<NativeLockEvidence>> for Blocking {
    fn from(graph: culprit_protocol::blocking::BlockingGraph<NativeLockEvidence>) -> Self {
        Self { chains: graph.chains.into_iter().map(BlockingChain::from).collect(), waiting: graph.waiting }
    }
}

pub fn analyze_in(
    profile: &culprit_model::Profile,
    sessions: &[Session],
    locks: &[LockWait],
    unqualified_owner_ids: &[String],
) -> Option<Blocking> {
    culprit_protocol::blocking::analyze_graph_in(profile, sessions, locks, unqualified_owner_ids).map(Blocking::from)
}

fn graph_in<'a>(
    profile: &culprit_model::Profile,
    children: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    contexts: &HashMap<&str, &Session>,
    lock_of: &HashMap<&str, &LockWait>,
) -> Option<Blocking> {
    culprit_protocol::blocking::build_graph_in(profile, children, contexts, lock_of).map(Blocking::from)
}

/// Plain-language lock description classified by the owning engine profile.
pub fn lock_kind_in(
    profile: &culprit_model::Profile,
    wait_type: Option<&str>,
    lock: Option<&LockWait>,
) -> Option<String> {
    culprit_protocol::blocking::lock_kind_in(profile, wait_type, lock)
}

/// Plain-language lock phrase combining the classified lock kind with the locked object, when known.
pub fn lock_phrase_in(
    profile: &culprit_model::Profile,
    wait_type: Option<&str>,
    lock: Option<&LockWait>,
) -> Option<String> {
    culprit_protocol::blocking::lock_phrase_in(profile, wait_type, lock)
}

fn chain_in(profile: &culprit_model::Profile, head: &str, tree: BlockNode) -> BlockingChain {
    culprit_protocol::blocking::build_chain_in(profile, head, tree.into()).into()
}

#[cfg(test)]
mod tests {
    use super::{LockWait, Session, analyze_in};
    use culprit_protocol::blocking::HeadKind;

    fn session(id: &str, state: &str, blocked_by: Option<&str>) -> Session {
        Session {
            resource_usage: None,
            progress_eligible: None,
            sql_context: None,
            activity_key: None,
            action_target: None,
            id: id.into(),
            user: Some("app".into()),
            application: None,
            host: None,
            database: Some("shop".into()),
            state: state.into(),
            command: None,
            wait: blocked_by.map(|_| "LCK_M_U".into()),
            waiting_on_lock: Some(blocked_by.is_some()),
            wait_resources: None,
            wait_ms: blocked_by.map(|_| 30_000.0),
            blocked_by: blocked_by.map(str::to_string),
            elapsed_ms: Some(48_000.0),
            transaction_ms: Some(49_000.0),
            cpu_ms: None,
            reads: None,
            sql: None,
            maintenance: None,
        }
    }

    fn lock(session: &str) -> LockWait {
        LockWait {
            session: session.into(),
            mode: Some("U".into()),
            resource: Some("KEY".into()),
            object: Some("shop.orders".into()),
            index: Some("PK_orders".into()),
            native: None,
        }
    }

    #[test]
    fn scoped_live_blocking_matches_saved_for_each_engine() {
        let answers = [
            r#"Object {"chains": Array [Object {"advice": String("The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 41 rolls its transaction back and frees everyone behind it. SET XACT_ABORT ON in the application makes an error roll the transaction back instead of leaving it open."), "head": String("41"), "head_kind": String("idle-in-transaction"), "head_ms": Number(48000.0), "headline": String("Session 41 has been idle in an open transaction for 48.0 s; 1 session waits behind it (an update lock on shop.orders)."), "lock": Object {"index": String("PK_orders"), "mode": String("U"), "native": Null, "object": String("shop.orders"), "resource": String("KEY"), "session": String("42")}, "longest_wait_ms": Number(30000.0), "transaction_ms": Number(49000.0), "tree": Object {"children": Array [Object {"children": Array [], "context": Object {"application": Null, "blocked_by": String("41"), "command": Null, "cpu_ms": Null, "database": String("shop"), "elapsed_ms": Number(48000.0), "host": Null, "id": String("42"), "reads": Null, "sql": Null, "state": String("suspended"), "transaction_ms": Number(49000.0), "user": String("app"), "wait": String("LCK_M_U"), "wait_ms": Number(30000.0), "waiting_on_lock": Bool(true)}, "key": String("42"), "lock": Object {"index": String("PK_orders"), "mode": String("U"), "native": Null, "object": String("shop.orders"), "resource": String("KEY"), "session": String("42")}, "session": String("42"), "waits_for": String("an update lock on shop.orders")}], "context": Object {"application": Null, "blocked_by": Null, "command": Null, "cpu_ms": Null, "database": String("shop"), "elapsed_ms": Number(48000.0), "host": Null, "id": String("41"), "reads": Null, "sql": Null, "state": String("idle in transaction"), "transaction_ms": Number(49000.0), "user": String("app"), "wait": Null, "wait_ms": Null, "waiting_on_lock": Bool(false)}, "key": String("41"), "lock": Null, "session": String("41"), "waits_for": Null}, "wait_type": String("LCK_M_U"), "waiters": Number(1)}], "waiting": Number(1)}"#,
            r#"Object {"chains": Array [Object {"advice": String("The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 41 rolls its transaction back and frees everyone behind it. Set idle_in_transaction_session_timeout so the server ends sessions that sit in a transaction."), "head": String("41"), "head_kind": String("idle-in-transaction"), "head_ms": Number(48000.0), "headline": String("Session 41 has been idle in an open transaction for 48.0 s; 1 session waits behind it (a row lock on shop.orders)."), "lock": Object {"index": Null, "mode": String("ShareLock"), "native": Null, "object": String("shop.orders"), "resource": String("transactionid"), "session": String("42")}, "longest_wait_ms": Number(30000.0), "transaction_ms": Number(49000.0), "tree": Object {"children": Array [Object {"children": Array [], "context": Object {"application": Null, "blocked_by": String("41"), "command": Null, "cpu_ms": Null, "database": String("shop"), "elapsed_ms": Number(48000.0), "host": Null, "id": String("42"), "reads": Null, "sql": Null, "state": String("active"), "transaction_ms": Number(49000.0), "user": String("app"), "wait": String("Lock: transactionid"), "wait_ms": Number(30000.0), "waiting_on_lock": Bool(true)}, "key": String("42"), "lock": Object {"index": Null, "mode": String("ShareLock"), "native": Null, "object": String("shop.orders"), "resource": String("transactionid"), "session": String("42")}, "session": String("42"), "waits_for": String("a row lock on shop.orders")}], "context": Object {"application": Null, "blocked_by": Null, "command": Null, "cpu_ms": Null, "database": String("shop"), "elapsed_ms": Number(48000.0), "host": Null, "id": String("41"), "reads": Null, "sql": Null, "state": String("idle in transaction"), "transaction_ms": Number(49000.0), "user": String("app"), "wait": Null, "wait_ms": Null, "waiting_on_lock": Bool(false)}, "key": String("41"), "lock": Null, "session": String("41"), "waits_for": Null}, "wait_type": String("Lock: transactionid"), "waiters": Number(1)}], "waiting": Number(1)}"#,
            r#"Object {"chains": Array [Object {"advice": String("The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 41 rolls its transaction back and frees everyone behind it. Keep transactions short; waiters give up after innodb_lock_wait_timeout (50 s by default)."), "head": String("41"), "head_kind": String("idle-in-transaction"), "head_ms": Number(48000.0), "headline": String("Session 41 has been idle in an open transaction for 48.0 s; 1 session waits behind it (an exclusive row lock on shop.orders)."), "lock": Object {"index": String("PRIMARY"), "mode": String("X,REC_NOT_GAP"), "native": Null, "object": String("shop.orders"), "resource": String("RECORD"), "session": String("42")}, "longest_wait_ms": Number(30000.0), "transaction_ms": Number(49000.0), "tree": Object {"children": Array [Object {"children": Array [], "context": Object {"application": Null, "blocked_by": String("41"), "command": Null, "cpu_ms": Null, "database": String("shop"), "elapsed_ms": Number(48000.0), "host": Null, "id": String("42"), "reads": Null, "sql": Null, "state": String("active"), "transaction_ms": Number(49000.0), "user": String("app"), "wait": String("updating"), "wait_ms": Number(30000.0), "waiting_on_lock": Bool(true)}, "key": String("42"), "lock": Object {"index": String("PRIMARY"), "mode": String("X,REC_NOT_GAP"), "native": Null, "object": String("shop.orders"), "resource": String("RECORD"), "session": String("42")}, "session": String("42"), "waits_for": String("an exclusive row lock on shop.orders")}], "context": Object {"application": Null, "blocked_by": Null, "command": Null, "cpu_ms": Null, "database": String("shop"), "elapsed_ms": Number(48000.0), "host": Null, "id": String("41"), "reads": Null, "sql": Null, "state": String("idle in transaction"), "transaction_ms": Number(49000.0), "user": String("app"), "wait": Null, "wait_ms": Null, "waiting_on_lock": Bool(false)}, "key": String("41"), "lock": Null, "session": String("41"), "waits_for": Null}, "wait_type": Null, "waiters": Number(1)}], "waiting": Number(1)}"#,
            r#"Object {"chains": Array [Object {"advice": String("The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 41 rolls its transaction back and frees everyone behind it. Keep write transactions short: SQLite allows one writer at a time, and the others wait busy_timeout, then fail with SQLITE_BUSY."), "head": String("41"), "head_kind": String("idle-in-transaction"), "head_ms": Number(48000.0), "headline": String("Session 41 has been idle in an open transaction for 48.0 s; 1 session waits behind it (a lock on shop.orders)."), "lock": Object {"index": Null, "mode": Null, "native": Null, "object": String("shop.orders"), "resource": Null, "session": String("42")}, "longest_wait_ms": Number(30000.0), "transaction_ms": Number(49000.0), "tree": Object {"children": Array [Object {"children": Array [], "context": Object {"application": Null, "blocked_by": String("41"), "command": Null, "cpu_ms": Null, "database": String("shop"), "elapsed_ms": Number(48000.0), "host": Null, "id": String("42"), "reads": Null, "sql": Null, "state": String("active"), "transaction_ms": Number(49000.0), "user": String("app"), "wait": Null, "wait_ms": Number(30000.0), "waiting_on_lock": Bool(true)}, "key": String("42"), "lock": Object {"index": Null, "mode": Null, "native": Null, "object": String("shop.orders"), "resource": Null, "session": String("42")}, "session": String("42"), "waits_for": String("a lock on shop.orders")}], "context": Object {"application": Null, "blocked_by": Null, "command": Null, "cpu_ms": Null, "database": String("shop"), "elapsed_ms": Number(48000.0), "host": Null, "id": String("41"), "reads": Null, "sql": Null, "state": String("idle in transaction"), "transaction_ms": Number(49000.0), "user": String("app"), "wait": Null, "wait_ms": Null, "waiting_on_lock": Bool(false)}, "key": String("41"), "lock": Null, "session": String("41"), "waits_for": Null}, "wait_type": Null, "waiters": Number(1)}], "waiting": Number(1)}"#,
            r#"Object {"chains": Array [Object {"advice": String("The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 41 rolls its transaction back and frees everyone behind it. Inspect the recorded query ID and its terminal exception on the reporting node."), "head": String("41"), "head_kind": String("idle-in-transaction"), "head_ms": Number(48000.0), "headline": String("Session 41 has been idle in an open transaction for 48.0 s; 1 session waits behind it (a lock on shop.orders)."), "lock": Object {"index": Null, "mode": Null, "native": Null, "object": String("shop.orders"), "resource": Null, "session": String("42")}, "longest_wait_ms": Number(30000.0), "transaction_ms": Number(49000.0), "tree": Object {"children": Array [Object {"children": Array [], "context": Object {"application": Null, "blocked_by": String("41"), "command": Null, "cpu_ms": Null, "database": String("shop"), "elapsed_ms": Number(48000.0), "host": Null, "id": String("42"), "reads": Null, "sql": Null, "state": String("active"), "transaction_ms": Number(49000.0), "user": String("app"), "wait": Null, "wait_ms": Number(30000.0), "waiting_on_lock": Bool(true)}, "key": String("42"), "lock": Object {"index": Null, "mode": Null, "native": Null, "object": String("shop.orders"), "resource": Null, "session": String("42")}, "session": String("42"), "waits_for": String("a lock on shop.orders")}], "context": Object {"application": Null, "blocked_by": Null, "command": Null, "cpu_ms": Null, "database": String("shop"), "elapsed_ms": Number(48000.0), "host": Null, "id": String("41"), "reads": Null, "sql": Null, "state": String("idle in transaction"), "transaction_ms": Number(49000.0), "user": String("app"), "wait": Null, "wait_ms": Null, "waiting_on_lock": Bool(false)}, "key": String("41"), "lock": Null, "session": String("41"), "waits_for": Null}, "wait_type": Null, "waiters": Number(1)}], "waiting": Number(1)}"#,
        ];
        let mut expected = [0, 1, 1, 2, 3, 4].into_iter().map(|index| answers[index]);
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let id = owner.id();
            let (sessions, locks) = if id == culprit_portable_roster::engine_ids::MSSQL {
                ([session("41", "idle in transaction", None), session("42", "suspended", Some("41"))], [lock("42")])
            } else if id == culprit_portable_roster::engine_ids::POSTGRES
                || id == culprit_portable_roster::engine_ids::YUGABYTE
            {
                let mut waiter = session("42", "active", Some("41"));
                waiter.wait = Some("Lock: transactionid".into());
                let row_lock = LockWait {
                    session: "42".into(),
                    mode: Some("ShareLock".into()),
                    resource: Some("transactionid".into()),
                    object: Some("shop.orders".into()),
                    index: None,
                    native: None,
                };
                ([session("41", "idle in transaction", None), waiter], [row_lock])
            } else if id == culprit_portable_roster::engine_ids::MYSQL {
                let mut waiter = session("42", "active", Some("41"));
                waiter.wait = Some("updating".into());
                let row_lock = LockWait {
                    session: "42".into(),
                    mode: Some("X,REC_NOT_GAP".into()),
                    resource: Some("RECORD".into()),
                    object: Some("shop.orders".into()),
                    index: Some("PRIMARY".into()),
                    native: None,
                };
                ([session("41", "idle in transaction", None), waiter], [row_lock])
            } else {
                let mut waiter = session("42", "active", Some("41"));
                waiter.wait = None;
                let object_lock = LockWait {
                    session: "42".into(),
                    mode: None,
                    resource: None,
                    object: Some("shop.orders".into()),
                    index: None,
                    native: None,
                };
                ([session("41", "idle in transaction", None), waiter], [object_lock])
            };
            let scoped = analyze_in(owner.spec(), &sessions, &locks, &[]).unwrap();
            assert_eq!(format!("{:?}", serde_json::to_value(scoped).unwrap()), expected.next().unwrap(), "{id}");
        }
        assert!(expected.next().is_none());
    }

    #[test]
    fn a_running_head_is_named_by_its_statement() {
        let roster = culprit_portable_roster::builtin_roster();
        // MySQL's process list says "Query" for every statement; the statement's first keyword says what it is.
        let mut head = session("114", "running", None);
        head.command = Some("Query".into());
        head.sql = Some("select sleep(40)".into());
        let waiter = session("115", "suspended", Some("114"));
        let b = crate::blocking::analyze_in(
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).spec(),
            &[head.clone(), waiter.clone()],
            &[lock("115")],
            &[],
        )
        .unwrap();
        assert!(b.chains[0].headline.contains("running a SELECT statement"), "{}", b.chains[0].headline);
        // SQL Server's command is already the verb.
        head.command = Some("UPDATE".into());
        head.sql = None;
        let b = crate::blocking::analyze_in(
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).spec(),
            &[head, waiter],
            &[lock("115")],
            &[],
        )
        .unwrap();
        assert!(b.chains[0].headline.contains("running an UPDATE statement"), "{}", b.chains[0].headline);
    }

    #[test]
    fn nobody_waiting_is_no_blocking() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        assert!(
            crate::blocking::analyze_in(
                crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).spec(),
                &[session("51", "running", None)],
                &[],
                &[]
            )
            .is_none()
        );
    }

    #[test]
    fn an_idle_head_with_a_tree_of_waiters() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let sessions = [
            session("57", "sleeping", None),
            session("61", "suspended", Some("57")),
            session("64", "suspended", Some("61")),
            session("70", "suspended", Some("57")),
            session("80", "running", None),
        ];
        let b = crate::blocking::analyze_in(
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).spec(),
            &sessions,
            &[lock("61"), lock("70")],
            &[],
        )
        .unwrap();
        assert_eq!(b.chains.len(), 1);
        let c = &b.chains[0];
        assert_eq!((c.head.as_str(), c.head_kind, c.waiters), ("57", HeadKind::IdleInTransaction, 3));
        assert_eq!(b.waiting, 3);
        assert_eq!(c.tree.children.len(), 2);
        assert_eq!(
            c.headline,
            "Session 57 has been idle in an open transaction for 48.0 s; 3 sessions wait behind it (an update lock on shop.orders)."
        );
        assert!(c.advice.contains("XACT_ABORT"));
    }

    #[test]
    fn a_blocker_this_login_cannot_see() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let b = crate::blocking::analyze_in(
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec(),
            &[session("61", "active", Some("99"))],
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(b.chains[0].head_kind, HeadKind::Unknown);
        assert!(b.chains[0].tree.context.is_none());
        assert_eq!(b.chains[0].tree.children[0].context.as_ref().unwrap().id, "61");
    }

    #[test]
    fn a_cycle_still_gets_a_head() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let b = crate::blocking::analyze_in(
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).spec(),
            &[session("61", "suspended", Some("62")), session("62", "suspended", Some("61"))],
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(b.chains.len(), 1);
        assert_eq!(b.chains[0].waiters, 1);
    }

    #[test]
    fn an_unqualified_owner_who_is_also_waiting_keeps_every_topology_edge() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let postgres_profile =
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec();
        let mut intermediate = session("20", "active", Some("30"));
        intermediate.command = Some("DELETE".into());
        intermediate.sql = Some("DELETE FROM private_old_request".into());
        intermediate.application = Some("old-owner-program".into());
        intermediate.wait_ms = Some(900_000.0);
        let sessions = [session("10", "active", Some("20")), intermediate, session("30", "idle", None)];
        let locks = [lock("10"), lock("20")];
        let known = crate::blocking::analyze_in(postgres_profile, &sessions, &locks, &[]).unwrap();
        let qualified = crate::blocking::analyze_in(postgres_profile, &sessions, &locks, &["20".into()]).unwrap();
        assert_eq!(qualified.waiting, 2);
        assert_eq!(qualified.chains.len(), 1);
        let chain = &qualified.chains[0];
        let middle = &chain.tree.children[0];
        assert_eq!(chain.tree.context.as_ref(), Some(&sessions[2]));
        assert_eq!(middle.session, "20");
        assert!(middle.context.is_none());
        assert_eq!(middle.lock, known.chains[0].tree.children[0].lock, "keep the independently observed lock");
        assert_eq!(middle.children[0].session, "10");
        assert_eq!(middle.children[0].context.as_ref(), Some(&sessions[0]));
        assert_eq!(known.chains[0].longest_wait_ms, Some(900_000.0));
        assert_eq!(
            chain.longest_wait_ms,
            Some(30_000.0),
            "an unqualified owner's old duration cannot explain this chain"
        );
        assert!(chain.wait_type.is_none());
        assert_eq!(
            sessions[1].sql.as_deref(),
            Some("DELETE FROM private_old_request"),
            "retain the independent original row"
        );
    }

    #[test]
    fn an_unqualified_cycle_head_keeps_topology_but_cannot_supply_old_sql_or_timing_context() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let postgres_profile =
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec();
        let mut old = session("10", "active", Some("20"));
        old.command = Some("DELETE".into());
        old.sql = Some("DELETE FROM private_old_request".into());
        let sessions = [old, session("20", "active", Some("10"))];
        let locks = [lock("10"), lock("20")];
        let known = crate::blocking::analyze_in(postgres_profile, &sessions, &locks, &[]).unwrap();
        let qualified = crate::blocking::analyze_in(postgres_profile, &sessions, &locks, &["10".into()]).unwrap();
        assert_eq!(qualified.waiting, known.waiting);
        assert_eq!(qualified.chains.len(), known.chains.len());
        let chain = &qualified.chains[0];
        assert_eq!(chain.tree.session, known.chains[0].tree.session);
        assert_eq!(chain.tree.children[0], known.chains[0].tree.children[0]);
        assert!(chain.tree.context.is_none());
        assert_eq!(chain.longest_wait_ms, known.chains[0].longest_wait_ms, "waiter observations survive");
        assert_eq!(chain.head_kind, HeadKind::Unknown);
        assert!(chain.head_ms.is_none() && chain.transaction_ms.is_none());
        assert!(!chain.headline.contains("DELETE") && !chain.headline.contains("private_old_request"));
        assert_ne!(chain.headline, known.chains[0].headline);
    }

    #[test]
    fn qualified_nodes_carry_the_exact_original_session_without_a_later_lookup() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let mut head = session("20", "active", None);
        head.sql = Some("SELECT qualified_original".into());
        head.application = Some("qualified-program".into());
        head.host = Some("qualified-host".into());
        let waiter = session("10", "active", Some("20"));
        let mut sessions = [head.clone(), waiter.clone()];
        let blocking = crate::blocking::analyze_in(
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec(),
            &sessions,
            &[lock("10")],
            &[],
        )
        .unwrap();
        sessions[0].sql = Some("DELETE FROM replacement_request".into());
        let tree = &blocking.chains[0].tree;
        assert_eq!(tree.context.as_ref(), Some(&head));
        assert_eq!(tree.children[0].context.as_ref(), Some(&waiter));
        assert_eq!(tree.context.as_ref().unwrap().id, tree.session);
        assert_eq!(tree.children[0].context.as_ref().unwrap().id, tree.children[0].session);
    }

    #[test]
    fn repeated_session_ids_never_choose_a_context_or_double_count_a_waiter() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let mut head = session("20", "active", None);
        head.sql = Some("SELECT first_request".into());
        let mut replacement = head.clone();
        replacement.sql = Some("DELETE FROM replacement_request".into());
        let waiter = session("10", "active", Some("20"));
        for repeated in [head.clone(), replacement] {
            let sessions = [head.clone(), repeated, waiter.clone(), waiter.clone()];
            let blocking = crate::blocking::analyze_in(
                crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec(),
                &sessions,
                &[],
                &[],
            )
            .unwrap();
            let chain = &blocking.chains[0];
            assert_eq!(blocking.waiting, 1);
            assert_eq!(chain.head_kind, HeadKind::Unknown);
            assert!(chain.tree.context.is_none());
            assert_eq!(chain.tree.children.len(), 1);
            assert!(chain.tree.children[0].context.is_none());
            assert!(chain.longest_wait_ms.is_none());
        }
    }

    #[test]
    fn conflicting_parent_rows_preserve_each_edge_without_counting_one_waiter_twice() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let sessions = [
            session("30", "active", None),
            session("10", "active", Some("30")),
            session("20", "active", Some("10")),
            session("20", "active", Some("30")),
        ];
        let blocking = crate::blocking::analyze_in(
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec(),
            &sessions,
            &[],
            &[],
        )
        .unwrap();
        let chain = &blocking.chains[0];
        assert_eq!(blocking.waiting, 2);
        assert_eq!(chain.waiters, 2);
        let children = &chain.tree.children;
        assert_eq!(children[0].session, "10");
        assert_eq!(children[0].children[0].session, "20");
        assert!(children[0].children[0].context.is_none());
        assert_eq!(children[1].session, "20");
        assert!(children[1].context.is_none());
        assert!(children[1].children.is_empty(), "a repeated identity cannot expand the graph again");
    }

    #[test]
    fn a_repeated_waiter_under_separate_heads_is_counted_once_across_chains() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let sessions = [
            session("30", "active", None),
            session("40", "active", None),
            session("20", "active", Some("30")),
            session("20", "active", Some("40")),
        ];
        let blocking = crate::blocking::analyze_in(
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec(),
            &sessions,
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(blocking.chains.len(), 2);
        assert_eq!(blocking.waiting, 1);
        for chain in &blocking.chains {
            assert_eq!(chain.waiters, 1);
            assert_eq!(chain.tree.children[0].session, "20");
            assert!(chain.tree.children[0].context.is_none());
        }
    }

    // Every kind of head, word for word, on each engine using that engine's own native states and waits.
    #[test]
    fn chains_say_who_blocks_in_english() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut out = Vec::new();
        let pg_lock = |sid: &str| LockWait {
            session: sid.into(),
            mode: Some("ShareLock".into()),
            resource: Some("transactionid".into()),
            object: Some("shop.orders".into()),
            index: None,
            native: None,
        };
        let mysql_lock = |sid: &str| LockWait {
            session: sid.into(),
            mode: Some("X,REC_NOT_GAP".into()),
            resource: Some("RECORD".into()),
            object: Some("shop.orders".into()),
            index: Some("PRIMARY".into()),
            native: None,
        };
        let object_lock = |sid: &str| LockWait {
            session: sid.into(),
            mode: None,
            resource: None,
            object: Some("shop.orders".into()),
            index: None,
            native: None,
        };

        // SQL Server: sleeping, idle in transaction, running, dormant; LCK_M_S (RCSI), LCK_M_X, PAGELATCH.
        let mssql = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).spec();
        for state in ["sleeping", "idle in transaction", "running", "dormant"] {
            for (elapsed, waiters, wait) in
                [(Some(48_000.0), 1, "LCK_M_S"), (None, 2, "LCK_M_X"), (None, 1, "PAGELATCH")]
            {
                let mut head = session("57", state, None);
                head.elapsed_ms = elapsed;
                if state == "dormant" {
                    head.transaction_ms = None;
                }
                head.command = (state == "running" && waiters == 2).then(|| "INSERT".into());
                let mut sessions = vec![head];
                for w in 0..waiters {
                    let mut s = session(&format!("6{w}"), "suspended", Some("57"));
                    s.wait = Some(wait.into());
                    sessions.push(s);
                }
                let locks = if wait == "PAGELATCH" { vec![] } else { vec![lock("60")] };
                let c = &crate::blocking::analyze_in(mssql, &sessions, &locks, &[]).unwrap().chains[0];
                out.push(format!("\nmssql {state} {elapsed:?} {waiters} {wait}\n{}\n{}", c.headline, c.advice));
            }
        }
        let c =
            &crate::blocking::analyze_in(mssql, &[session("61", "active", Some("99"))], &[], &[]).unwrap().chains[0];
        out.push(format!("\nmssql unseen\n{}\n{}", c.headline, c.advice));

        // PostgreSQL & YugabyteDB: idle in transaction, active, idle (without tx); Lock: transactionid & IO wait.
        for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
            let spec = crate::test_support::engine(&roster, &engine).spec();
            for (state, has_tx, elapsed, waiters, wait, with_lock) in [
                ("idle in transaction", true, Some(48_000.0), 1, "Lock: transactionid", true),
                ("active", true, None, 2, "Lock: transactionid", true),
                ("idle", false, None, 1, "IO: DataFileRead", false),
            ] {
                let mut head = session("57", state, None);
                head.elapsed_ms = elapsed;
                if !has_tx {
                    head.transaction_ms = None;
                }
                head.command = (state == "active").then(|| "INSERT".into());
                let mut sessions = vec![head];
                for w in 0..waiters {
                    let mut s = session(&format!("6{w}"), "active", Some("57"));
                    s.wait = Some(wait.into());
                    sessions.push(s);
                }
                let locks = if with_lock { vec![pg_lock("60")] } else { vec![] };
                let c = &crate::blocking::analyze_in(spec, &sessions, &locks, &[]).unwrap().chains[0];
                out.push(format!("\n{engine} {state} {wait}\n{}\n{}", c.headline, c.advice));
            }
        }

        // MySQL: idle in transaction, active, sleep (without tx); lock wait from performance_schema, not processlist state.
        let mysql = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).spec();
        for (state, has_tx, elapsed, waiters, with_lock) in [
            ("idle in transaction", true, Some(48_000.0), 1, true),
            ("active", true, None, 2, true),
            ("sleep", false, None, 1, false),
        ] {
            let mut head = session("57", state, None);
            head.elapsed_ms = elapsed;
            if !has_tx {
                head.transaction_ms = None;
            }
            head.command = (state == "active").then(|| "INSERT".into());
            let mut sessions = vec![head];
            for w in 0..waiters {
                let mut s = session(&format!("6{w}"), "active", Some("57"));
                s.wait = Some("updating".into());
                sessions.push(s);
            }
            let locks = if with_lock { vec![mysql_lock("60")] } else { vec![] };
            let c = &crate::blocking::analyze_in(mysql, &sessions, &locks, &[]).unwrap().chains[0];
            out.push(format!("\nmysql {state} {with_lock}\n{}\n{}", c.headline, c.advice));
        }

        // SQLite: idle in transaction & idle; object-only lock phrase and busy_timeout advice.
        let sqlite = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::SQLITE).spec();
        let mut head = session("57", "idle in transaction", None);
        head.elapsed_ms = Some(48_000.0);
        let mut waiter = session("60", "active", Some("57"));
        waiter.wait = None;
        let c = &crate::blocking::analyze_in(sqlite, &[head, waiter], &[object_lock("60")], &[]).unwrap().chains[0];
        out.push(format!("\nsqlite idle in transaction\n{}\n{}", c.headline, c.advice));

        let got = out.join("\n");
        assert_eq!(
            got,
            r#"
mssql sleeping Some(48000.0) 1 LCK_M_S
Session 57 has been idle in an open transaction for 48.0 s; 1 session waits behind it (a shared lock on shop.orders).
The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 57 rolls its transaction back and frees everyone behind it. SET XACT_ABORT ON in the application makes an error roll the transaction back instead of leaving it open.

mssql sleeping None 2 LCK_M_X
Session 57 is idle in an open transaction; 2 sessions wait behind it (an exclusive lock on shop.orders).
The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 57 rolls its transaction back and frees everyone behind it. SET XACT_ABORT ON in the application makes an error roll the transaction back instead of leaving it open.

mssql sleeping None 1 PAGELATCH
Session 57 is idle in an open transaction; 1 session waits behind it (PAGELATCH).
The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 57 rolls its transaction back and frees everyone behind it. SET XACT_ABORT ON in the application makes an error roll the transaction back instead of leaving it open.

mssql idle in transaction Some(48000.0) 1 LCK_M_S
Session 57 has been idle in an open transaction for 48.0 s; 1 session waits behind it (a shared lock on shop.orders).
The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 57 rolls its transaction back and frees everyone behind it. SET XACT_ABORT ON in the application makes an error roll the transaction back instead of leaving it open.

mssql idle in transaction None 2 LCK_M_X
Session 57 is idle in an open transaction; 2 sessions wait behind it (an exclusive lock on shop.orders).
The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 57 rolls its transaction back and frees everyone behind it. SET XACT_ABORT ON in the application makes an error roll the transaction back instead of leaving it open.

mssql idle in transaction None 1 PAGELATCH
Session 57 is idle in an open transaction; 1 session waits behind it (PAGELATCH).
The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 57 rolls its transaction back and frees everyone behind it. SET XACT_ABORT ON in the application makes an error roll the transaction back instead of leaving it open.

mssql running Some(48000.0) 1 LCK_M_S
Session 57 has been running a statement for 48.0 s while holding locks; 1 session waits behind it (a shared lock on shop.orders).
A long statement is holding locks the others need. Look at its plan in Queries, and keep the transaction around it short: do reads and outside calls before it starts. The waiters only want to read: with READ_COMMITTED_SNAPSHOT on, readers use row versions and stop waiting on writers.

mssql running None 2 LCK_M_X
Session 57 is running an INSERT statement while holding locks; 2 sessions wait behind it (an exclusive lock on shop.orders).
A long statement is holding locks the others need. Look at its plan in Queries, and keep the transaction around it short: do reads and outside calls before it starts.

mssql running None 1 PAGELATCH
Session 57 is running a statement while holding locks; 1 session waits behind it (PAGELATCH).
A long statement is holding locks the others need. Look at its plan in Queries, and keep the transaction around it short: do reads and outside calls before it starts.

mssql dormant Some(48000.0) 1 LCK_M_S
Session 57 holds locks without running anything; 1 session waits behind it (a shared lock on shop.orders).
Session 57 isn't running anything but still holds locks, typically from a transaction the client never finished. Ending it releases them.

mssql dormant None 2 LCK_M_X
Session 57 holds locks without running anything; 2 sessions wait behind it (an exclusive lock on shop.orders).
Session 57 isn't running anything but still holds locks, typically from a transaction the client never finished. Ending it releases them.

mssql dormant None 1 PAGELATCH
Session 57 holds locks without running anything; 1 session waits behind it (PAGELATCH).
Session 57 isn't running anything but still holds locks, typically from a transaction the client never finished. Ending it releases them.

mssql unseen
Session 99 is reported as a blocker; 1 session waits behind it (an update lock).
Culprit could not safely match this blocker to its session details. Refresh the observation and verify its identity and visibility before attributing SQL or taking action.

postgres idle in transaction Lock: transactionid
Session 57 has been idle in an open transaction for 48.0 s; 1 session waits behind it (a row lock on shop.orders).
The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 57 rolls its transaction back and frees everyone behind it. Set idle_in_transaction_session_timeout so the server ends sessions that sit in a transaction.

postgres active Lock: transactionid
Session 57 is running an INSERT statement while holding locks; 2 sessions wait behind it (a row lock on shop.orders).
A long statement is holding locks the others need. Look at its plan in Queries, and keep the transaction around it short: do reads and outside calls before it starts.

postgres idle IO: DataFileRead
Session 57 holds locks without running anything; 1 session waits behind it (IO: DataFileRead).
Session 57 isn't running anything but still holds locks, typically from a transaction the client never finished. Ending it releases them.

yugabyte idle in transaction Lock: transactionid
Session 57 has been idle in an open transaction for 48.0 s; 1 session waits behind it (a row lock on shop.orders).
The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 57 rolls its transaction back and frees everyone behind it. Set idle_in_transaction_session_timeout so the server ends sessions that sit in a transaction.

yugabyte active Lock: transactionid
Session 57 is running an INSERT statement while holding locks; 2 sessions wait behind it (a row lock on shop.orders).
A long statement is holding locks the others need. Look at its plan in Queries, and keep the transaction around it short: do reads and outside calls before it starts.

yugabyte idle IO: DataFileRead
Session 57 holds locks without running anything; 1 session waits behind it (IO: DataFileRead).
Session 57 isn't running anything but still holds locks, typically from a transaction the client never finished. Ending it releases them.

mysql idle in transaction true
Session 57 has been idle in an open transaction for 48.0 s; 1 session waits behind it (an exclusive row lock on shop.orders).
The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 57 rolls its transaction back and frees everyone behind it. Keep transactions short; waiters give up after innodb_lock_wait_timeout (50 s by default).

mysql active true
Session 57 is running an INSERT statement while holding locks; 2 sessions wait behind it (an exclusive row lock on shop.orders).
A long statement is holding locks the others need. Look at its plan in Queries, and keep the transaction around it short: do reads and outside calls before it starts.

mysql sleep false
Session 57 holds locks without running anything; 1 session waits behind it.
Session 57 isn't running anything but still holds locks, typically from a transaction the client never finished. Ending it releases them.

sqlite idle in transaction
Session 57 has been idle in an open transaction for 48.0 s; 1 session waits behind it (a lock on shop.orders).
The application opened a transaction and stopped sending statements: usually a missing COMMIT, an error path that skips the ROLLBACK, or slow work (an HTTP call, a user prompt) done while the transaction is open. Ending session 57 rolls its transaction back and frees everyone behind it. Keep write transactions short: SQLite allows one writer at a time, and the others wait busy_timeout, then fail with SQLITE_BUSY."#
        );
    }
}
