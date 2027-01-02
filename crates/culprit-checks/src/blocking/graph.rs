//! Who holds the locks everyone else waits for: a tree for each session at the head of a queue.
use super::status::blocking_status;
use super::wording::{advice, lock_phrase, named_prepared, session_headline, transaction_name};
use culprit_model::{
    format,
    i18n::{Message, ReportText},
    message, t,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitOwner, Session, TransactionWaitOwner,
    activity::LockWait,
    blocking::{BlockNode, Blocking, BlockingChain, BlockingClassifier, HeadKind},
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// `unresolved` holds the owners that no row of `sessions` describes: a session whose row may be an older one with the
/// same id, or a transaction without a session.
pub fn analyze_graph_in<Native: Clone, C: BlockingClassifier + ?Sized>(
    classifier: &C,
    sessions: &[Session],
    locks: &[LockWait<Native>],
    unresolved: &[ActivityWaitOwner],
) -> Option<Blocking<Native>> {
    let mut contexts = unique_by_session(sessions.iter().map(|row| (row.id.as_str(), row)));
    let mut owners = HashMap::new();
    for owner in unresolved {
        match owner {
            ActivityWaitOwner::Session { id, .. } => {
                contexts.remove(id.as_str());
            }
            ActivityWaitOwner::Transaction { native_id, .. } => {
                owners.insert(native_id.as_str(), owner);
            }
            ActivityWaitOwner::Unknown { .. } => {}
        }
    }
    // A lock is independent evidence. Ambiguous resources lose only the object
    // and lock details, never the observed wait edges or a qualified session.
    let lock_of = unique_by_session(locks.iter().map(|lock| (lock.session.as_str(), lock)));
    let mut children: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for s in sessions {
        if let Some(blocker) = s.blocked_by.as_deref().filter(|b| *b != s.id) {
            children.entry(blocker).or_default().insert(&s.id);
        }
    }
    Graph { children, contexts, lock_of, owners }.render(classifier)
}

pub(super) struct Graph<'a, Native> {
    pub(super) children: BTreeMap<&'a str, BTreeSet<&'a str>>,
    pub(super) contexts: HashMap<&'a str, &'a Session>,
    pub(super) lock_of: HashMap<&'a str, &'a LockWait<Native>>,
    pub(super) owners: HashMap<&'a str, &'a ActivityWaitOwner>,
}

impl<'a, Native: Clone> Graph<'a, Native> {
    pub(super) fn render<C: BlockingClassifier + ?Sized>(&self, classifier: &C) -> Option<Blocking<Native>> {
        let children = &self.children;
        let has_parent = children.values().flat_map(|children| children.iter().copied()).collect::<BTreeSet<_>>();
        if children.is_empty() {
            return None;
        }

        // Nobody is known to block a head. A cycle (a deadlock being resolved right now) has no such session, so the
        // smallest id in it stands in as the head.
        let mut heads: Vec<&str> = children.keys().copied().filter(|id| !has_parent.contains(id)).collect();
        let mut placed: BTreeSet<&str> = BTreeSet::new();
        for head in &heads {
            collect(head, children, &mut placed);
        }
        for id in children.keys() {
            if !placed.contains(id) {
                heads.push(id);
                collect(id, children, &mut placed);
            }
        }

        let mut chains: Vec<BlockingChain<Native>> = heads
            .into_iter()
            .map(|head| {
                let mut seen = BTreeSet::new();
                let mut ancestors = BTreeSet::new();
                let tree = self.node(classifier, head, &mut seen, &mut ancestors);
                build_chain_in(classifier, tree, has_parent.contains(head))
            })
            .filter(|c| c.waiters > 0)
            .collect();
        // Every reader shows the first chains, or only the first one. An unknown wait comes after the known ones.
        let longest_wait = |chain: &BlockingChain<Native>| chain.longest_wait_ms.unwrap_or(f64::NEG_INFINITY);
        chains.sort_by(|a, b| {
            (b.status.cmp(&a.status))
                .then_with(|| longest_wait(b).total_cmp(&longest_wait(a)))
                .then_with(|| b.waiters.cmp(&a.waiters))
                .then_with(|| a.tree.key.cmp(&b.tree.key))
        });
        Some(Blocking { chains, waiting: has_parent.len() as u32, note: None })
    }

    fn node<C: BlockingClassifier + ?Sized>(
        &self,
        classifier: &C,
        id: &'a str,
        seen: &mut BTreeSet<&'a str>,
        ancestors: &mut BTreeSet<&'a str>,
    ) -> BlockNode<Native> {
        let head = ancestors.is_empty();
        let children_nodes = if seen.insert(id) {
            ancestors.insert(id);
            let kids = self
                .children
                .get(id)
                .into_iter()
                .flatten()
                .filter(|c| !ancestors.contains(**c))
                .copied()
                .collect::<Vec<_>>();
            let nodes = kids.into_iter().map(|c| self.node(classifier, c, seen, ancestors)).collect();
            ancestors.remove(id);
            nodes
        } else {
            Vec::new()
        };
        let context = self.contexts.get(id).map(|session| (*session).clone());
        let lock = if head { None } else { self.lock_of.get(id).map(|l| (*l).clone()) };
        let waits_for = if head {
            None
        } else {
            let wait_type = if classifier.session_wait_reports_lock_type() {
                context.as_ref().and_then(|s| s.wait.as_deref())
            } else {
                None
            };
            let phrase = || lock_phrase(classifier, wait_type, lock.as_ref());
            phrase().map(|_| ReportText::worded(|| phrase().unwrap_or_default()))
        };
        let owner = self.owners.get(id).copied();
        let (session, transaction) = match owner {
            Some(ActivityWaitOwner::Session { id, .. }) => (id.as_str(), None),
            Some(ActivityWaitOwner::Transaction { native_id, owner }) => {
                (native_id.as_str(), Some(transaction_name(*owner, native_id).render()))
            }
            Some(ActivityWaitOwner::Unknown { native_id, .. }) => (native_id.as_str(), None),
            None => (id, None),
        };
        BlockNode {
            key: id.to_string(),
            session: session.to_owned(),
            owner: owner.cloned(),
            transaction,
            context,
            lock,
            waits_for,
            children: children_nodes,
        }
    }
}

fn unique_by_session<'a, Row>(rows: impl Iterator<Item = (&'a str, &'a Row)>) -> HashMap<&'a str, &'a Row> {
    let mut unique = HashMap::new();
    for (id, row) in rows {
        unique.entry(id).and_modify(|entry| *entry = None).or_insert(Some(row));
    }
    unique.into_iter().filter_map(|(id, row)| row.map(|value| (id, value))).collect()
}

fn collect<'a>(id: &'a str, children: &BTreeMap<&'a str, BTreeSet<&'a str>>, placed: &mut BTreeSet<&'a str>) {
    if !placed.insert(id) {
        return;
    }
    for child in children.get(id).into_iter().flatten() {
        collect(child, children, placed);
    }
}

fn most_common<T: Ord>(items: impl Iterator<Item = T>) -> Option<T> {
    let mut counts: BTreeMap<T, usize> = BTreeMap::new();
    for item in items {
        *counts.entry(item).or_default() += 1;
    }
    counts.into_iter().max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0))).map(|(k, _)| k)
}

/// A server also names those as blockers that are only ahead in the queue. So a head that waits for somebody unknown isn't
/// said to hold a lock, whatever its state is. `is_blocked` says that the read names its blocker, as in a cycle.
fn head_kind<C: BlockingClassifier + ?Sized>(classifier: &C, session: Option<&Session>, is_blocked: bool) -> HeadKind {
    match session {
        None => HeadKind::Unknown,
        Some(session) if session.waiting_on_lock == Some(true) && !is_blocked => HeadKind::Waiting,
        Some(session) => classifier.classify_head_state(&session.state, session.transaction_ms.is_some()),
    }
}

/// For a read that can lack somebody who waits, or whom they wait for: nobody knows then whether a chain goes on behind its
/// head. The row of the head doesn't settle that, because some engines never say there whom a session waits for.
pub(crate) fn doubt_heads<Native>(blocking: &mut Blocking<Native>) {
    let add = |text: &mut ReportText, sentence| *text = Message::append_paragraph(text.message(), sentence).into();
    for chain in &mut blocking.chains {
        // The words for a head without a row, and for one that is seen waiting, leave it open already. A transaction that has
        // no session waits for nobody.
        if chain.tree.context.as_ref().is_some_and(|head| head.waiting_on_lock != Some(true)) {
            add(&mut chain.headline, message!("view.case.headline.may_go_on"));
            add(&mut chain.advice, message!("core.blocking.advice.may_go_on", head = chain.head.as_str()));
        }
    }
}

/// Link the most common resource to its recorded waiter. The most common wait
/// is an independent aggregate and may describe another child entirely.
fn lock_witness<Native>(direct: &[BlockNode<Native>]) -> Option<&BlockNode<Native>> {
    let (object, mode, resource) = most_common(
        direct.iter().filter_map(|node| node.lock.as_ref()).map(|lock| (&lock.object, &lock.mode, &lock.resource)),
    )?;
    direct.iter().find(|node| {
        node.lock.as_ref().is_some_and(|lock| (&lock.object, &lock.mode, &lock.resource) == (object, mode, resource))
    })
}

fn build_chain_in<Native: Clone, C: BlockingClassifier + ?Sized>(
    classifier: &C,
    tree: BlockNode<Native>,
    is_blocked: bool,
) -> BlockingChain<Native> {
    let head = tree.session.as_str();
    let session = tree.context.as_ref();
    let kind = head_kind(classifier, session, is_blocked);
    let all = tree.descendants();
    let waiters = all.iter().map(|node| node.key.as_str()).collect::<BTreeSet<_>>().len() as u32;
    let longest_wait_ms = all
        .iter()
        .filter_map(|n| n.context.as_ref().and_then(|s| s.wait_ms.or(s.elapsed_ms)))
        .fold(None, |acc: Option<f64>, v| Some(acc.map_or(v, |a| a.max(v))));
    let wait_type = if !classifier.session_wait_reports_lock_type() {
        None
    } else {
        most_common(tree.children.iter().filter_map(|n| n.context.as_ref().and_then(|s| s.wait.clone())))
    };
    let witness = lock_witness(&tree.children);
    let lock = witness.and_then(|node| node.lock.clone());
    let lock_wait = match witness {
        Some(node) if classifier.session_wait_reports_lock_type() => {
            node.context.as_ref().and_then(|session| session.wait.as_deref())
        }
        Some(_) => None,
        None => wait_type.as_deref(),
    };
    let head_ms = session.and_then(|s| s.elapsed_ms);
    let transaction_ms = session.and_then(|s| s.transaction_ms);
    let behind = || match lock_phrase(classifier, lock_wait, lock.as_ref()) {
        Some(lock) => {
            t!("core.blocking.behind_on", n = waiters, count = format::digits(waiters.to_string()), lock = lock)
        }
        None => t!("core.blocking.behind", n = waiters, count = format::digits(waiters.to_string())),
    };
    let mut behind_head = tree.children.iter().filter_map(|node| node.context.as_ref()).peekable();
    let is_only_candidate = behind_head.peek().is_some()
        && behind_head.all(|session| session.blocking_status == Some(ActivityBlockingStatus::OnlyCandidate));
    let prepared = tree.owner.as_ref().and_then(named_prepared);
    let headline = ReportText::worded(|| match &tree.owner {
        _ if let Some(id) = prepared => {
            let count = format::digits(waiters.to_string());
            t!("core.blocking.headline.prepared_named", id = id, n = waiters, count = count)
        }
        Some(ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, .. }) => {
            t!("core.blocking.headline.prepared", n = waiters, count = format::digits(waiters.to_string()))
        }
        Some(ActivityWaitOwner::Transaction { .. }) => {
            t!("core.blocking.headline.transaction", n = waiters, count = format::digits(waiters.to_string()))
        }
        _ => {
            let headline = session_headline(kind, head, session, &behind());
            if is_only_candidate { [headline, t!("core.blocking.headline.likely")].join(" ") } else { headline }
        }
    });
    let wait_type = wait_type.filter(|w| classifier.is_lock_wait_type(w));
    let advice = ReportText::worded(|| match &tree.owner {
        Some(ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, .. })
            if let Some(advice) = classifier.prepared_transaction_advice() =>
        {
            advice
        }
        Some(ActivityWaitOwner::Transaction { .. }) => t!("core.blocking.advice.transaction"),
        Some(_) if session.is_some() && kind != HeadKind::Waiting => t!("core.blocking.advice.native_session"),
        _ => advice(classifier, kind, head, session, wait_type.as_deref()),
    });
    BlockingChain {
        head: head.to_string(),
        head_kind: kind,
        head_ms,
        transaction_ms,
        waiters,
        longest_wait_ms,
        status: blocking_status(waiters, longest_wait_ms),
        wait_type,
        lock,
        headline,
        advice,
        tree,
        case: None,
    }
}

#[cfg(test)]
mod tests {
    use super::{analyze_graph_in, doubt_heads};
    use crate::blocking::made_up_engine::{ENGINE, MadeUpEngine};
    use culprit_model::{dialect::MaintenanceKind, profile::UNKNOWN_SESSION_STATE, reports::dashboard::TileStatus};
    use culprit_protocol::{
        ActivityWaitOwner, Session, TransactionWaitOwner,
        activity::LockWait,
        blocking::{Blocking, HeadKind},
    };

    fn session(id: &str, state: &str, blocked_by: Option<&str>, wait: Option<&str>) -> Session {
        Session {
            resource_usage: None,
            progress_eligible: None,
            blocking_status: None,
            sql_context: None,
            code: None,
            sql_unavailable: None,
            activity_key: None,
            action_target: None,
            id: id.into(),
            user: Some("app".into()),
            application: None,
            host: None,
            database: Some("shop".into()),
            state: state.into(),
            command: None,
            wait: wait.map(str::to_string),
            waiting_on_lock: Some(blocked_by.is_some()),
            wait_resources: None,
            wait_ms: blocked_by.map(|_| 5_000.0),
            blocked_by: blocked_by.map(str::to_string),
            elapsed_ms: Some(12_000.0),
            transaction_ms: Some(15_000.0),
            cpu_ms: None,
            reads: None,
            sql: None,
            maintenance: None,
        }
    }

    fn running(id: &str) -> Session {
        session(id, "busy", None, None)
    }

    fn waiter(id: &str, blocker: &str) -> Session {
        session(id, "waiting", Some(blocker), Some("CUSTOM_READ_LOCK"))
    }

    fn analyze(sessions: &[Session], locks: &[LockWait<()>], unresolved: &[ActivityWaitOwner]) -> Option<Blocking<()>> {
        analyze_graph_in(&ENGINE, sessions, locks, unresolved)
    }

    /// PostgreSQL only says that there is a prepared one. MySQL says which, so somebody can end it.
    #[test]
    fn a_prepared_transaction_that_the_server_names_is_said_to_block_and_how_to_end_it() {
        let said = |id: &str| {
            let owner = TransactionWaitOwner::Prepared;
            let prepared = ActivityWaitOwner::Transaction { native_id: id.into(), owner };
            let chain = analyze(&[waiter("2", id), waiter("3", "2")], &[], &[prepared]).unwrap().chains.remove(0);
            assert_eq!((chain.head.as_str(), chain.waiters), (id, 2));
            [chain.headline.as_str().to_owned(), chain.advice.as_str().to_owned()]
        };
        let headline = "The prepared transaction trx 1943 blocks 2 sessions, and no session works in it.";
        assert_eq!(said("trx 1943"), [headline, "End it with CUSTOM ROLLBACK."]);
        let [headline, advice] = said("0");
        assert!(headline.contains("individual transactions remain unresolved"), "{headline}");
        assert_eq!(advice, "End it with CUSTOM ROLLBACK.");
    }

    /// Only a head that seems to wait for nobody needs the doubt. The words for the others leave it open already.
    #[test]
    fn a_read_that_can_lack_a_wait_says_so_about_a_head_that_seems_to_wait_for_nobody() {
        let mut ahead = running("1");
        ahead.waiting_on_lock = Some(true);
        let mut unknown = running("1");
        unknown.waiting_on_lock = None;
        let prepared = ActivityWaitOwner::Transaction { native_id: "1".into(), owner: TransactionWaitOwner::Prepared };
        for (case, head, owners, is_doubted) in [
            ("it runs", Some(running("1")), vec![], true),
            ("nobody says whether it waits", Some(unknown), vec![], true),
            ("it waits", Some(ahead), vec![], false),
            ("it has no row", None, vec![], false),
            ("it is a transaction", None, vec![prepared], false),
        ] {
            let sessions: Vec<_> = head.into_iter().chain([waiter("2", "1")]).collect();
            let certain = analyze(&sessions, &[], &owners).unwrap().chains.remove(0);
            let mut graph = analyze(&sessions, &[], &owners).unwrap();
            doubt_heads(&mut graph);
            let doubted = graph.chains.remove(0);
            let and = |said: &str, doubt: &str| if is_doubted { format!("{said} {doubt}") } else { said.to_owned() };
            assert_eq!(
                *doubted.headline,
                and(&certain.headline, "Whether it was waiting itself isn't known."),
                "{case}"
            );
            let advice = "Find out whether session 1 waits for another one before you end it.";
            assert_eq!(*doubted.advice, and(&certain.advice, advice), "{case}");
            assert_eq!(doubted.head_kind, certain.head_kind, "{case}");
        }
    }

    /// A session the engine named as the owner, and whose row can't be proven to be the same session.
    fn unmatched(id: &str) -> ActivityWaitOwner {
        ActivityWaitOwner::Session { id: id.into(), generation: None }
    }

    fn table_lock(waiter: &str, object: &str) -> LockWait<()> {
        LockWait {
            session: waiter.into(),
            mode: Some("CUSTOM_WRITE".into()),
            resource: Some("TABLE".into()),
            object: Some(object.into()),
            index: None,
            native: None,
        }
    }

    #[test]
    fn a_head_that_waits_itself_is_never_said_to_hold_the_lock() {
        for (waits, kind) in
            [(Some(true), HeadKind::Waiting), (Some(false), HeadKind::Running), (None, HeadKind::Running)]
        {
            let head = Session { waiting_on_lock: waits, ..running("1") };
            let graph = analyze(&[head, waiter("2", "1")], &[], &[]).unwrap();
            let chain = &graph.chains[0];
            assert_eq!((chain.head.as_str(), chain.head_kind, chain.waiters), ("1", kind, 1));
            let is_unsure = waits == Some(true);
            assert_eq!(chain.headline.contains("may only be ahead in the queue"), is_unsure, "{}", chain.headline);
            assert_eq!(chain.headline.contains("holding locks"), !is_unsure, "{}", chain.headline);
            assert_eq!(chain.advice.contains("Whom session 1 waits for"), is_unsure, "{}", chain.advice);
        }
    }

    /// PostgreSQL shows everybody whose session it is, and only some logins what it does.
    #[test]
    fn a_head_whose_state_is_hidden_is_named_and_is_said_neither_to_run_nor_to_be_idle() {
        for (application, from) in [(Some("nightly"), "application nightly"), (None, "an unknown application")] {
            let head = Session {
                user: Some("payroll".into()),
                application: application.map(Into::into),
                waiting_on_lock: None,
                elapsed_ms: None,
                transaction_ms: None,
                ..session("1", UNKNOWN_SESSION_STATE, None, None)
            };
            let chain = analyze(&[head, waiter("2", "1")], &[], &[]).unwrap().chains.remove(0);
            assert_eq!(chain.head_kind, HeadKind::Unknown);
            let headline = format!(
                "Session 1 is reported as a blocker; 1 session waits behind it (a shared row lock). The session came \
                 from {from} and login payroll, but Culprit's login may not see what it does."
            );
            assert_eq!(chain.headline.as_str(), headline);
            let advice = "Ask whoever runs session 1 what it does, or look again with a login that may see all \
                          sessions. Ending it undoes whatever transaction it has open, so find that out first.";
            assert_eq!(chain.advice.as_str(), advice);
        }
    }

    #[test]
    fn ambiguous_waiter_locks_cannot_choose_an_object_by_input_order() {
        let sessions = [session("1", "busy", None, None), session("2", "waiting", Some("1"), Some("CUSTOM_READ_LOCK"))];
        let mut locks = [table_lock("2", "shop.orders"), table_lock("2", "shop.users")];
        let expected = analyze_graph_in::<(), _>(&ENGINE, &sessions, &[], &[]).unwrap();
        for _ in 0..2 {
            let graph = analyze_graph_in(&ENGINE, &sessions, &locks, &[]).unwrap();
            assert_eq!(graph, expected);
            locks.reverse();
        }
        let one = analyze_graph_in(&ENGINE, &sessions, &locks[..1], &[unmatched("2")]).unwrap();
        assert_eq!(one.chains[0].lock.as_ref(), Some(&locks[0]));
        assert!(one.chains[0].tree.children[0].context.is_none());
    }

    #[test]
    fn the_blocking_headline_pairs_an_object_only_with_its_own_waiter() {
        let sessions = [
            session("1", "busy", None, None),
            session("2", "waiting", Some("1"), Some("CUSTOM_READ_LOCK")),
            session("3", "waiting", Some("1"), Some("CUSTOM_READ_LOCK")),
            session("4", "waiting", Some("1"), Some("OTHER_WAIT")),
        ];
        let graph = analyze_graph_in(&ENGINE, &sessions, &[table_lock("4", "shop.orders")], &[]).unwrap();
        let chain = &graph.chains[0];
        assert_eq!(chain.wait_type.as_deref(), Some("CUSTOM_READ_LOCK"));
        assert_eq!(chain.lock.as_ref().unwrap().session, "4");
        assert!(chain.headline.contains("an exclusive table lock on shop.orders"), "{}", chain.headline);
        assert!(chain.advice.contains("Enable snapshot readers on the custom engine."));
    }

    #[test]
    fn the_engine_decides_what_the_head_is_doing_and_what_prevents_it() {
        let lock: LockWait<()> = LockWait {
            session: "2".into(),
            mode: Some("CUSTOM_WRITE".into()),
            resource: Some("TABLE".into()),
            object: Some("shop.orders".into()),
            index: None,
            native: None,
        };
        let idle_graph = analyze_graph_in(
            &ENGINE,
            &[session("1", "parked", None, None), session("2", "waiting", Some("1"), Some("CUSTOM_READ_LOCK"))],
            std::slice::from_ref(&lock),
            &[],
        )
        .unwrap();
        let chain = &idle_graph.chains[0];
        assert_eq!(chain.head_kind, HeadKind::IdleInTransaction);
        assert_eq!(chain.wait_type.as_deref(), Some("CUSTOM_READ_LOCK"));
        assert!(chain.advice.contains("Configure custom_idle_tx_timeout."));

        let running_graph = analyze_graph_in(
            &ENGINE,
            &[session("1", "busy", None, None), session("2", "waiting", Some("1"), Some("CUSTOM_READ_LOCK"))],
            std::slice::from_ref(&lock),
            &[],
        )
        .unwrap();
        assert_eq!(running_graph.chains[0].head_kind, HeadKind::Running);
        assert!(running_graph.chains[0].advice.contains("Enable snapshot readers on the custom engine."));
    }

    #[test]
    fn a_running_head_is_named_by_its_statement() {
        let headline = |command: Option<&str>, sql: Option<&str>, maintenance| {
            let mut head = running("114");
            head.command = command.map(str::to_string);
            head.sql = sql.map(str::to_string);
            head.maintenance = maintenance;
            analyze(&[head, waiter("115", "114")], &[], &[]).unwrap().chains.remove(0).headline
        };
        for (command, sql, statement) in [
            // Some engines report one command for every statement; its first keyword says what it is.
            (Some("Query"), Some("select sleep(40)"), "a SELECT statement"),
            (Some("UPDATE"), None, "an UPDATE statement"),
            (None, Some("(SELECT 1) UNION (SELECT 2)"), "a SELECT statement"),
            (None, Some("WITH recent AS (SELECT 1) SELECT * FROM recent"), "a SELECT statement"),
            (None, Some("VACUUM orders"), "a statement"),
        ] {
            let headline = headline(command, sql, None);
            assert!(headline.contains(&format!("running {statement} for")), "{headline}");
        }
        let kind = MaintenanceKind::IndexRebuild;
        let headline = headline(Some("ALTER"), None, Some(kind));
        assert!(headline.contains(&kind.label()) && !headline.contains("an ALTER statement"), "{headline}");
    }

    #[test]
    fn nobody_waiting_is_no_blocking() {
        assert!(analyze(&[running("51")], &[], &[]).is_none());
        assert!(analyze(&[waiter("51", "51")], &[], &[]).is_none(), "a session doesn't block itself");
    }

    #[test]
    fn an_idle_head_with_a_tree_of_waiters() {
        let sessions = [
            session("57", "parked", None, None),
            waiter("61", "57"),
            waiter("64", "61"),
            waiter("70", "57"),
            running("80"),
        ];
        let locks = [table_lock("61", "shop.orders"), table_lock("70", "shop.orders")];
        let b = analyze(&sessions, &locks, &[]).unwrap();
        assert_eq!(b.chains.len(), 1);
        let c = &b.chains[0];
        assert_eq!((c.head.as_str(), c.head_kind, c.waiters), ("57", HeadKind::IdleInTransaction, 3));
        assert_eq!(b.waiting, 3);
        assert_eq!(c.tree.children.len(), 2);
        assert_eq!(
            c.headline,
            "Session 57 has been idle in an open transaction for 12.0 s; 3 sessions wait behind it (a shared row lock on shop.orders)."
        );
        assert!(c.advice.contains("Configure custom_idle_tx_timeout."));
    }

    #[test]
    fn the_most_urgent_chain_comes_first() {
        let waits = |id: &str, blocker: &str, wait_ms: Option<f64>| Session {
            wait_ms,
            elapsed_ms: None,
            ..waiter(id, blocker)
        };
        let order = |sessions: &[Session]| {
            let chains = analyze(sessions, &[], &[]).unwrap().chains;
            chains.into_iter().map(|chain| (chain.head, chain.status)).collect::<Vec<_>>()
        };
        let chain = |head: &str, status| (head.to_owned(), status);
        let (short, long) = (Some(2_000.0), Some(600_000.0));
        assert_eq!(
            order(&[waits("31", "30", short), waits("32", "30", short), waits("41", "40", long)]),
            [chain("40", TileStatus::Bad), chain("30", TileStatus::Watch)],
            "ten minutes for one before two seconds for two"
        );
        assert_eq!(
            order(&[
                waits("31", "30", Some(20.0)),
                waits("41", "40", None),
                waits("42", "40", None),
                waits("51", "50", Some(900.0)),
            ]),
            [chain("50", TileStatus::Info), chain("30", TileStatus::Info), chain("40", TileStatus::Info)],
            "the longest wait next, the unknown ones last"
        );
        let many = ["61", "62", "63", "64", "65"].map(|id| waits(id, "60", Some(20.0)));
        assert_eq!(
            order(&[&many[..], &[waits("51", "50", Some(900.0))]].concat()),
            [chain("60", TileStatus::Watch), chain("50", TileStatus::Info)],
            "five sessions waiting are worth a look before one longer wait"
        );
    }

    #[test]
    fn of_equally_long_waits_the_biggest_chain_comes_first_and_then_the_order_of_the_keys() {
        let sessions = [
            running("30"),
            running("40"),
            running("50"),
            waiter("31", "30"),
            waiter("41", "40"),
            waiter("51", "50"),
            waiter("52", "50"),
        ];
        let heads = |sessions: &[Session]| {
            analyze(sessions, &[], &[]).unwrap().chains.into_iter().map(|chain| chain.head).collect::<Vec<_>>()
        };
        assert_eq!(heads(&sessions), ["50", "30", "40"]);
        let mut reversed = sessions;
        reversed.reverse();
        assert_eq!(heads(&reversed), ["50", "30", "40"]);
    }

    #[test]
    fn a_waiter_without_a_recorded_wait_counts_the_time_its_request_has_run() {
        let mut unknown = waiter("61", "57");
        unknown.wait_ms = None;
        let sessions = [running("57"), waiter("60", "57"), unknown];
        assert_eq!(analyze(&sessions, &[], &[]).unwrap().chains[0].longest_wait_ms, Some(12_000.0));
    }

    #[test]
    fn a_chain_is_as_urgent_as_its_longest_wait() {
        let status = |wait_ms| {
            let mut last = waiter("61", "60");
            last.wait_ms = Some(wait_ms);
            analyze(&[running("57"), waiter("60", "57"), last], &[], &[]).unwrap().chains[0].status
        };
        assert_eq!(status(45_000.0), TileStatus::Bad);
        assert_eq!(status(100.0), TileStatus::Watch, "the first waiter has waited five seconds");
    }

    #[test]
    fn a_blocker_this_login_cannot_see() {
        let b = analyze(&[waiter("61", "99")], &[], &[]).unwrap();
        assert_eq!(b.chains[0].head_kind, HeadKind::Unknown);
        assert!(b.chains[0].tree.context.is_none());
        assert_eq!(b.chains[0].tree.children[0].context.as_ref().unwrap().id, "61");
    }

    #[test]
    fn a_cycle_still_gets_a_head() {
        let b = analyze(&[waiter("61", "62"), waiter("62", "61")], &[], &[]).unwrap();
        assert_eq!(b.chains.len(), 1);
        assert_eq!(b.chains[0].waiters, 1);
        assert_eq!(b.waiting, 2, "its head waits as well");
        assert_ne!(b.chains[0].head_kind, HeadKind::Waiting, "the read says for whom");
    }

    /// SQL Server reports these owners as sessions -2 and -3, PostgreSQL a prepared transaction as session 0. None of
    /// them is a session, and whoever waits for one is blocked all the same.
    #[test]
    fn a_transaction_without_a_session_still_blocks_and_is_not_called_a_session() {
        for (owner, name) in [
            (TransactionWaitOwner::Prepared, "Prepared transaction"),
            (TransactionWaitOwner::Orphaned, "Orphaned transaction"),
            (TransactionWaitOwner::Recovery, "Recovery transaction"),
            (TransactionWaitOwner::Active, "Transaction 0"),
        ] {
            let unresolved = [ActivityWaitOwner::Transaction { native_id: "0".into(), owner }];
            let blocking = analyze(&[waiter("10", "0"), waiter("11", "10")], &[], &unresolved).unwrap();
            let chain = &blocking.chains[0];
            assert_eq!((blocking.waiting, blocking.chains.len(), chain.waiters), (2, 1, 2));
            assert_eq!(chain.tree.owner.as_ref(), Some(&unresolved[0]));
            assert_eq!(chain.tree.transaction.as_deref(), Some(name));
            assert_eq!(chain.tree.children[0].transaction, None);
            assert!(!chain.headline.contains("ession 0"), "{}", chain.headline);
            assert!(chain.headline.to_lowercase().contains("transaction"), "{}", chain.headline);
        }
    }

    #[test]
    fn an_unqualified_owner_who_is_also_waiting_keeps_every_topology_edge() {
        let mut intermediate = waiter("20", "30");
        intermediate.command = Some("DELETE".into());
        intermediate.sql = Some("DELETE FROM private_old_request".into());
        intermediate.application = Some("old-owner-program".into());
        intermediate.wait_ms = Some(900_000.0);
        let sessions = [waiter("10", "20"), intermediate, session("30", "parked", None, None)];
        let locks = [table_lock("10", "shop.orders"), table_lock("20", "shop.orders")];
        let known = analyze(&sessions, &locks, &[]).unwrap();
        let qualified = analyze(&sessions, &locks, &[unmatched("20")]).unwrap();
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
            Some(5_000.0),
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
        let mut old = waiter("10", "20");
        old.command = Some("DELETE".into());
        old.sql = Some("DELETE FROM private_old_request".into());
        let sessions = [old, waiter("20", "10")];
        let locks = [table_lock("10", "shop.orders"), table_lock("20", "shop.orders")];
        let known = analyze(&sessions, &locks, &[]).unwrap();
        let qualified = analyze(&sessions, &locks, &[unmatched("10")]).unwrap();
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
        let mut head = running("20");
        head.sql = Some("SELECT qualified_original".into());
        head.application = Some("qualified-program".into());
        head.host = Some("qualified-host".into());
        let waiter = waiter("10", "20");
        let mut sessions = [head.clone(), waiter.clone()];
        let blocking = analyze(&sessions, &[table_lock("10", "shop.orders")], &[]).unwrap();
        sessions[0].sql = Some("DELETE FROM replacement_request".into());
        let tree = &blocking.chains[0].tree;
        assert_eq!(tree.context.as_ref(), Some(&head));
        assert_eq!(tree.children[0].context.as_ref(), Some(&waiter));
        assert_eq!(tree.context.as_ref().unwrap().id, tree.session);
        assert_eq!(tree.children[0].context.as_ref().unwrap().id, tree.children[0].session);
    }

    #[test]
    fn repeated_session_ids_never_choose_a_context_or_double_count_a_waiter() {
        let mut head = running("20");
        head.sql = Some("SELECT first_request".into());
        let mut replacement = head.clone();
        replacement.sql = Some("DELETE FROM replacement_request".into());
        let waiter = waiter("10", "20");
        for repeated in [head.clone(), replacement] {
            let sessions = [head.clone(), repeated, waiter.clone(), waiter.clone()];
            let blocking = analyze(&sessions, &[], &[]).unwrap();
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
        let sessions = [running("30"), waiter("10", "30"), waiter("20", "10"), waiter("20", "30")];
        let blocking = analyze(&sessions, &[], &[]).unwrap();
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
        let sessions = [running("30"), running("40"), waiter("20", "30"), waiter("20", "40")];
        let blocking = analyze(&sessions, &[], &[]).unwrap();
        assert_eq!(blocking.chains.len(), 2);
        assert_eq!(blocking.waiting, 1);
        for chain in &blocking.chains {
            assert_eq!(chain.waiters, 1);
            assert_eq!(chain.tree.children[0].session, "20");
            assert!(chain.tree.children[0].context.is_none());
        }
    }

    #[test]
    fn a_session_that_waits_for_two_others_lists_its_own_waiters_once() {
        let sessions = [running("30"), waiter("10", "30"), waiter("20", "10"), waiter("20", "30"), waiter("25", "20")];
        let blocking = analyze(&sessions, &[], &[]).unwrap();
        let chain = &blocking.chains[0];
        assert_eq!(chain.waiters, 3);
        let children = &chain.tree.children;
        assert_eq!(children[0].children[0].children[0].session, "25");
        assert_eq!(children[1].session, "20");
        assert!(children[1].children.is_empty());
    }

    #[test]
    fn a_chain_reports_its_most_common_wait_only_when_it_is_a_lock_wait() {
        let chain = |waits: &[&str]| {
            let mut sessions = vec![running("1")];
            sessions.extend(
                waits.iter().enumerate().map(|(n, wait)| session(&format!("2{n}"), "waiting", Some("1"), Some(wait))),
            );
            analyze(&sessions, &[], &[]).unwrap().chains.remove(0)
        };
        let tied = chain(&["CUSTOM_WRITE_LOCK", "CUSTOM_READ_LOCK"]);
        assert_eq!(tied.wait_type.as_deref(), Some("CUSTOM_READ_LOCK"), "a tie takes the first name");
        let other = chain(&["OTHER_WAIT", "OTHER_WAIT", "CUSTOM_READ_LOCK"]);
        assert_eq!(other.wait_type, None);
        assert!(other.headline.ends_with("3 sessions wait behind it (OTHER_WAIT)."), "{}", other.headline);
    }

    #[test]
    fn a_wait_that_does_not_name_a_lock_leaves_the_words_to_the_recorded_lock() {
        let sessions = [running("1"), waiter("2", "1")];
        let locks = [table_lock("2", "shop.orders")];
        for (waits_name_locks, wait_type, lock) in [
            (true, Some("CUSTOM_READ_LOCK"), "a shared row lock on shop.orders"),
            (false, None, "an exclusive table lock on shop.orders"),
        ] {
            let graph = analyze_graph_in(&MadeUpEngine { waits_name_locks }, &sessions, &locks, &[]).unwrap();
            let chain = &graph.chains[0];
            assert_eq!(chain.wait_type.as_deref(), wait_type);
            assert_eq!(chain.tree.children[0].waits_for.as_deref(), Some(lock));
            assert!(chain.headline.contains(lock), "{}", chain.headline);
        }
    }
}
