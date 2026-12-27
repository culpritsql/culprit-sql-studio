//! A retained blocking cause needs one qualified native root. The chain summary describes
//! all waiters and cannot identify the object or wait of the original request.

use culprit_model::ActivityKey;
use culprit_protocol::{
    ActivitySnapshotDescription, NativeReadContext,
    activity::{ActivityBlockingFocusResult, ActivityIndex, ActivityLock, ActivityPoint, ActivitySession, LockWait},
    blocking::{BlockNode, Blocking, BlockingChain, HeadKind},
};

pub(crate) struct FocusedRoot<'a, L> {
    chain: &'a BlockingChain<L>,
    head: &'a ActivityKey,
    direct: Option<&'a BlockNode<L>>,
}

/// The only chain in which the original request waits.
///
/// A later request ending does not invalidate the earlier native point. The result
/// describes that point only and does not authorize an action on a current request.
pub(crate) fn focused_chain<'a, S, L>(
    graph: &'a Blocking<L>,
    context: &NativeReadContext,
    snapshot: &ActivitySnapshotDescription,
    result: &ActivityBlockingFocusResult<ActivityPoint<S, L>>,
    read_complete: bool,
) -> Option<&'a BlockingChain<L>> {
    if !read_complete || !result.has_visible_point(context, snapshot) {
        return None;
    }
    let victim = &result.focus.original.key;
    let mut chains = graph.chains.iter().filter(|chain| contains_request(&chain.tree, victim));
    let chain = chains.next()?;
    chains.next().is_none().then_some(chain)
}

/// The session at the head of that chain. `None` if it isn't one, or if the read has no row of it.
pub(crate) fn focused_root<'a, L>(chain: &'a BlockingChain<L>, victim: &ActivityKey) -> Option<FocusedRoot<'a, L>> {
    let head = activity_key(&chain.tree)?;
    let direct = chain.tree.children.iter().find(|child| activity_key(child) == Some(victim));
    Some(FocusedRoot { chain, head, direct })
}

fn activity_key<L>(node: &BlockNode<L>) -> Option<&ActivityKey> {
    node.context.as_ref()?.activity_key.as_ref()
}

fn contains_request<L>(node: &BlockNode<L>, request: &ActivityKey) -> bool {
    activity_key(node) == Some(request) || node.children.iter().any(|child| contains_request(child, request))
}

impl<'a, L> FocusedRoot<'a, L> {
    /// Only a direct edge can support engine-specific advice about a lock held by this root.
    pub(crate) fn direct_lock(&self) -> Option<(&'a ActivityKey, &'a str, &'a LockWait<L>)> {
        let waiter = self.direct?;
        Some((self.head, waiter.context.as_ref()?.wait.as_deref()?, waiter.lock.as_ref()?))
    }

    /// What the read saw of the session at the head.
    pub(crate) fn head_row<'r, S: ActivitySession>(
        &self,
        index: &ActivityIndex<'r, ActivityPoint<S, L>>,
    ) -> Option<&'r ActivityPoint<S, L>>
    where
        L: ActivityLock,
    {
        index.by_key().get(self.head).copied()
    }

    /// A native open transaction count can qualify an idle owner even when
    /// the provider cannot measure the transaction's age.
    pub(crate) fn idle_transaction<S: ActivitySession>(
        &self,
        index: &ActivityIndex<'_, ActivityPoint<S, L>>,
    ) -> Option<&'a BlockingChain<L>>
    where
        L: ActivityLock,
    {
        let open = match self.chain.head_kind {
            HeadKind::IdleInTransaction => true,
            HeadKind::Running | HeadKind::Waiting | HeadKind::Unknown => false,
            HeadKind::Idle => {
                self.head_row(index).is_some_and(|row| row.idle && row.open_transactions.is_some_and(|n| n > 0))
            }
        };
        open.then_some(self.chain)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::{FocusedRoot, focused_chain, focused_root};
    use crate::blocking::from_activity;
    use crate::blocking::made_up_engine::{
        ENGINE, Point, context, focus_on, idle_session, index, request, session_owner, snapshot, waits_on,
    };
    use culprit_model::error::ErrorCode;
    use culprit_protocol::{
        ActivitySnapshotDescription, ActivityWaitOwner, NativeReadContext, TransactionWaitOwner,
        activity::{ActivityBlockingFocusResult, LockWait},
        blocking::{Blocking, HeadKind},
    };

    fn graph(rows: &[Point]) -> Blocking<Infallible> {
        from_activity(&index(rows), &context(), &ENGINE).unwrap().unwrap()
    }

    fn root_of<'a>(
        graph: &'a Blocking<Infallible>,
        context: &NativeReadContext,
        snapshot: &ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult<Point>,
        read_complete: bool,
    ) -> Option<FocusedRoot<'a, Infallible>> {
        let chain = focused_chain(graph, context, snapshot, result, read_complete)?;
        focused_root(chain, &result.focus.original.key)
    }

    /// Request 42 waits for a session that is idle in a transaction.
    fn waiting() -> [Point; 2] {
        let holder = idle_session("43");
        let mut waiter = request("42");
        waits_on(&mut waiter, vec![session_owner(&holder)]);
        [waiter, holder]
    }

    #[test]
    fn a_retained_lock_needs_one_visible_root_and_the_original_request_edge() {
        let mut rows = waiting();
        let result = focus_on(&rows[0]);
        let (context, snapshot) = (context(), snapshot());
        let lock = LockWait { session: "42".into(), object: Some("orders".into()), ..Default::default() };
        let wait = rows[0].wait.as_mut().unwrap();
        wait.resources = Some(vec![lock.clone()]);
        wait.owners
            .push(ActivityWaitOwner::Transaction { native_id: "0".into(), owner: TransactionWaitOwner::Prepared });
        let two_heads = graph(&rows);
        assert_eq!(two_heads.chains.len(), 2);
        assert!(root_of(&two_heads, &context, &snapshot, &result, true).is_none());

        rows[0].wait.as_mut().unwrap().owners.truncate(1);
        let graph = graph(&rows);
        let root = root_of(&graph, &context, &snapshot, &result, true).unwrap();
        assert_eq!(root.direct_lock(), Some((&rows[1].key, "ROW_LOCK", &lock)));
        assert!(root_of(&graph, &context, &snapshot, &result, false).is_none());
        let mut denied = snapshot.clone();
        denied.coverage.error_code = Some(ErrorCode::PermissionDenied);
        assert!(root_of(&graph, &context, &denied, &result, true).is_none());
        let mut other = result.clone();
        other.focus.original.key.session.generation.push_str("-other");
        assert!(root_of(&graph, &context, &snapshot, &other, true).is_none());
    }

    #[test]
    fn a_request_blocked_through_another_one_has_a_root_but_no_direct_lock() {
        let mut holder = idle_session("43");
        holder.open_transactions = Some(1);
        let (mut waiter, mut middle) = (request("42"), request("44"));
        waits_on(&mut waiter, vec![session_owner(&middle)]);
        waits_on(&mut middle, vec![session_owner(&holder)]);
        for row in [&mut waiter, &mut middle] {
            let lock = LockWait { session: row.key.session.id.clone(), ..Default::default() };
            row.wait.as_mut().unwrap().resources = Some(vec![lock]);
        }
        let result = focus_on(&waiter);
        let rows = [waiter, middle, holder];
        let graph = graph(&rows);
        let root = root_of(&graph, &context(), &snapshot(), &result, true).unwrap();
        assert!(root.direct_lock().is_none(), "the lock session 44 waits for isn't the one 42 waits for");
        assert_eq!(root.idle_transaction(&index(&rows)).unwrap().head, "43");
    }

    #[test]
    fn an_idle_head_is_blamed_only_for_a_transaction_that_is_known_to_be_open() {
        for (state, open, blamed) in [
            ("parked", None, false),
            ("parked", Some(0), false),
            ("parked", Some(1), true),
            ("parked in transaction", None, true),
            ("busy", Some(1), false),
        ] {
            let mut rows = waiting();
            rows[1].state = state.into();
            rows[1].open_transactions = open;
            let graph = graph(&rows);
            let result = focus_on(&rows[0]);
            let root = root_of(&graph, &context(), &snapshot(), &result, true).unwrap();
            assert_eq!(root.idle_transaction(&index(&rows)).is_some(), blamed, "{state} {open:?}");
        }
        let (mut waiter, mut ahead) = (request("42"), request("43"));
        ahead.open_transactions = Some(1);
        waits_on(&mut waiter, vec![session_owner(&ahead)]);
        waits_on(&mut ahead, vec![]);
        let rows = [waiter, ahead];
        let queued = graph(&rows);
        assert_eq!(queued.chains[0].head_kind, HeadKind::Waiting);
        let result = focus_on(&rows[0]);
        let root = root_of(&queued, &context(), &snapshot(), &result, true).unwrap();
        assert!(root.idle_transaction(&index(&rows)).is_none(), "it may only be ahead in the queue");
        let mut rows = waiting();
        rows[1].open_transactions = Some(1);
        let graph = graph(&rows);
        assert_eq!(graph.chains[0].head_kind, HeadKind::Idle);
        let result = focus_on(&rows[0]);
        let root = root_of(&graph, &context(), &snapshot(), &result, true).unwrap();
        rows[1].idle = false;
        assert!(root.idle_transaction(&index(&rows)).is_none(), "the session has moved on");
    }
}
