//! An authenticated frame contributes all observed wait edges. Only an unambiguous,
//! locally qualified session generation may contribute the request and lock detail.

use std::collections::{BTreeMap, BTreeSet, HashMap, btree_map::Entry};

use super::graph::Graph;
use culprit_model::{
    Counter, Digest, Result,
    error_detail::CollectionStop,
    plan::{ActivityClient, DefinitionPayload, shown_text},
};
use culprit_protocol::{
    NativeReadContext, Session, SessionStatementContext,
    activity::{ActivityIndex, ActivityLock, ActivityPoint, ActivitySession, ActivityWaitOwner, PreviousRequest},
    blocking::{Blocking, BlockingClassifier},
};

/// Classify one already validated frame. The binding selects the classifier for its owner.
pub fn from_activity<S: ActivitySession, L: ActivityLock + Clone>(
    index: &ActivityIndex<'_, ActivityPoint<S, L>>,
    context: &NativeReadContext,
    classifier: &impl BlockingClassifier,
) -> Result<Option<Blocking<L>>> {
    let edges: Vec<_> = index
        .blocking_observations()
        .into_iter()
        .map(|edge| {
            let session = edge.waiter.session;
            let waiter = ActivityWaitOwner::Session { id: session.id, generation: Some(session.generation) };
            (edge.owner, waiter)
        })
        .collect();
    let keys = owner_keys(&edges)?;
    let mut children = BTreeMap::<&str, BTreeSet<&str>>::new();
    for (owner, waiter) in &edges {
        if owner != waiter {
            children.entry(keys[owner].as_str()).or_default().insert(keys[waiter].as_str());
        }
    }

    let mut sessions = HashMap::new();
    let mut lock_of = HashMap::new();
    if context.has_qualified_local_owner() {
        for (owner, key) in &keys {
            let Some(identity) = owner.session() else { continue };
            let Some(row) = index.sole_session_member(&identity) else { continue };
            sessions.insert(key.as_str(), session(row));
            if let Some([resource]) = row.wait.as_ref().and_then(|wait| wait.resources.as_deref()) {
                lock_of.insert(key.as_str(), resource);
            }
        }
    }
    let contexts = sessions.iter().map(|(key, session)| (*key, session)).collect();
    let owners = keys.iter().map(|(owner, key)| (key.as_str(), *owner)).collect();
    Ok(Graph { children, contexts, lock_of, owners }.render(classifier))
}

// The digest is both a stable graph key and the tie-breaker for equally urgent chains.
// A native display id alone cannot distinguish owners or session generations.
fn owner_keys(edges: &[(ActivityWaitOwner, ActivityWaitOwner)]) -> Result<BTreeMap<&ActivityWaitOwner, String>> {
    let mut keys = BTreeMap::new();
    for owner in edges.iter().flat_map(|(owner, waiter)| [owner, waiter]) {
        if let Entry::Vacant(slot) = keys.entry(owner) {
            let key = Digest::json(&("blocking-owner-v1", owner)).map_err(|_| CollectionStop::InvalidPage.error())?;
            slot.insert(key.into_string());
        }
    }
    Ok(keys)
}

fn number(value: Option<Counter>) -> Option<f64> {
    value.map(|value| value.get() as f64)
}
fn session<S: ActivitySession, L: ActivityLock>(row: &ActivityPoint<S, L>) -> Session {
    let current =
        (row.key.request.is_some() && row.statement.is_available()).then_some(SessionStatementContext::CurrentRequest);
    let ended = row.previous.as_ref().and_then(PreviousRequest::text);
    let previous = row.previous.as_ref().filter(|_| ended.is_some_and(DefinitionPayload::is_available));
    // Without any text, the reason is that of what the session ran last, if the server was asked for it.
    let sql = if previous.is_none() && row.statement.is_available() {
        &row.statement
    } else {
        ended.unwrap_or(&row.statement)
    };
    let shown = match sql {
        DefinitionPayload::Available { text, is_cut, .. } => Ok(shown_text(text, *is_cut).into_owned()),
        DefinitionPayload::Unavailable { reason } => Err(*reason),
    };
    let (sql, sql_unavailable) = Session::sql_or_reason(shown, row.code.as_ref());
    let client = row.client.as_ref().map(ActivityClient::shown).unwrap_or_default();
    Session {
        resource_usage: None,
        progress_eligible: None,
        blocking_status: row.blocking_status.is_concluded().then_some(row.blocking_status),
        sql_context: current.or_else(|| previous.map(PreviousRequest::context)),
        activity_key: Some(row.key.clone()),
        id: row.key.session.id.clone(),
        action_target: None,
        user: client.user,
        application: client.application,
        host: client.host,
        database: row.database.clone(),
        state: row.state.clone(),
        command: row.command.clone(),
        wait: row.wait.as_ref().and_then(|wait| wait.native_type.clone()),
        wait_ms: row.wait.as_ref().and_then(|wait| number(wait.elapsed_ms)),
        wait_resources: None,
        blocked_by: None,
        elapsed_ms: number(row.elapsed_ms),
        transaction_ms: number(row.transaction_age_ms),
        cpu_ms: None,
        reads: None,
        sql,
        code: row.code.clone(),
        sql_unavailable,
        maintenance: (row.is_valid()
            && !row.idle
            && row.key.request.is_some()
            && row.statement_identity.is_some()
            && row.statement.is_available())
        .then(|| row.statement_maintenance.and_then(culprit_model::StatementMaintenance::maintenance_kind))
        .flatten(),
        waiting_on_lock: row.waiting_on_lock,
    }
}

#[cfg(test)]
mod tests {
    use super::from_activity;
    use crate::blocking::made_up_engine::{
        ENGINE, Point, context, idle_session, index, request, session_owner, waits_on,
    };
    use culprit_model::{
        NativeIdentity, StatementMaintenance,
        dialect::MaintenanceKind,
        plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    };
    use culprit_protocol::{
        ActivityWaitOwner, NativeReadContext, SessionStatementContext, SourcePartition, TransactionWaitOwner,
        activity::{ActivityIndex, CodeContent, CodeIdentity, CodePhase, LockWait, PreviousRequest, RequestCode},
        blocking::{Blocking, HeadKind},
    };
    use std::convert::Infallible;

    fn graph(rows: &[Point]) -> Blocking<Infallible> {
        graph_in(&index(rows), &context())
    }

    fn graph_in(index: &ActivityIndex<'_, Point>, context: &NativeReadContext) -> Blocking<Infallible> {
        from_activity(index, context, &ENGINE).unwrap().unwrap()
    }

    /// Request 42 waits for session 43 on one table.
    fn waiting() -> [Point; 2] {
        let holder = request("43");
        let mut waiter = request("42");
        waits_on(&mut waiter, vec![session_owner(&holder)]);
        waiter.wait.as_mut().unwrap().resources = Some(vec![lock("shop.orders")]);
        [waiter, holder]
    }

    fn lock(object: &str) -> LockWait<Infallible> {
        LockWait { session: "42".into(), object: Some(object.into()), ..Default::default() }
    }

    #[test]
    fn a_blocker_from_a_saved_capture_is_named_without_its_password() {
        let mut rows = waiting();
        rows[1].client = Some(ActivityClient {
            application: serde_json::from_value("App=orders;Pwd=pa55".into()).unwrap(),
            user: Some("reader".into()),
            host: Some("app-2".into()),
        });
        let graph = graph(&rows);
        let head = graph.chains[0].tree.context.as_ref().unwrap();
        assert_eq!(head.application.as_deref(), Some("App=orders;Pwd=…"));
        assert_eq!((head.user.as_deref(), head.host.as_deref()), (Some("reader"), Some("app-2")));
    }

    #[test]
    fn an_unproven_session_or_server_keeps_the_wait_but_lends_no_details() {
        let rows = waiting();
        let known = &graph(&rows).chains[0];
        assert_eq!((known.head.as_str(), known.head_kind, known.waiters), ("43", HeadKind::Running, 1));
        assert_eq!(known.tree.children[0].lock, Some(lock("shop.orders")));
        assert_eq!(
            known.tree.key, "9bce6b710bf69f0449ef0a172e4dd49d3589da9fb065b17db1d7479c551d350a",
            "ties between chains are broken by this key"
        );

        let mut unknown_server = context();
        let SourcePartition::InstanceLocal { epoch, .. } = &mut unknown_server.partition else { unreachable!() };
        *epoch = None;
        let mut peer = rows[1].clone();
        peer.key.request.as_mut().unwrap().id = "2".into();
        let shared = [rows[0].clone(), rows[1].clone(), peer];
        for (case, graph, waiter_known) in [
            ("server", graph_in(&index(&rows), &unknown_server), false),
            ("two requests in the head's session", graph(&shared), true),
        ] {
            let chain = &graph.chains[0];
            assert_eq!((chain.head.as_str(), chain.head_kind, chain.waiters), ("43", HeadKind::Unknown, 1), "{case}");
            assert!(chain.tree.context.is_none(), "{case}");
            assert_eq!(chain.tree.children[0].context.is_some(), waiter_known, "{case}");
            assert_eq!(chain.tree.children[0].lock.is_some(), waiter_known, "{case}");
        }
    }

    #[test]
    fn a_session_that_is_only_ahead_in_the_queue_is_not_presented_as_the_holder() {
        let mut rows = waiting();
        waits_on(&mut rows[1], vec![]);
        let chain = graph(&rows).chains.remove(0);
        assert_eq!((chain.head.as_str(), chain.head_kind), ("43", HeadKind::Waiting));
        assert!(chain.advice.contains("Whom session 43 waits for"), "{}", chain.advice);

        // Once its own blocker is known, that one is the head and the session ahead is between them.
        let holder = request("44");
        rows[1].wait.as_mut().unwrap().owners = vec![session_owner(&holder)];
        let [waiter, ahead] = rows;
        let chain = graph(&[waiter, ahead, holder]).chains.remove(0);
        assert_eq!((chain.head.as_str(), chain.head_kind, chain.waiters), ("44", HeadKind::Running, 2));
    }

    #[test]
    fn two_locked_objects_leave_the_wait_without_one() {
        let mut rows = waiting();
        rows[0].wait.as_mut().unwrap().resources = Some(vec![lock("shop.orders"), lock("shop.users")]);
        let waiter = &graph(&rows).chains[0].tree.children[0];
        assert!(waiter.lock.is_none() && waiter.context.is_some());
    }

    #[test]
    fn owners_that_share_a_display_id_stay_separate_and_a_session_never_blocks_itself() {
        let mut rows = waiting();
        let unknown = ActivityWaitOwner::Session { id: "43".into(), generation: None };
        let prepared = ActivityWaitOwner::Transaction { native_id: "43".into(), owner: TransactionWaitOwner::Prepared };
        rows[0].wait.as_mut().unwrap().owners.extend([unknown, prepared]);
        let graph = graph(&rows);
        assert_eq!(graph.chains.iter().map(|chain| chain.head.as_str()).collect::<Vec<_>>(), ["43", "43", "43"]);
        assert_eq!(graph.waiting, 1);

        let own = session_owner(&rows[0]);
        rows[0].wait.as_mut().unwrap().owners = vec![own];
        assert!(from_activity(&index(&rows), &context(), &ENGINE).unwrap().is_none());
    }

    #[test]
    fn only_a_current_identified_statement_describes_the_session() {
        let maintenance = Some(StatementMaintenance::Maintenance { kind: MaintenanceKind::IndexRebuild });
        let mut running = request("43");
        running.statement_maintenance = maintenance;
        let mut unidentified = running.clone();
        unidentified.statement_identity = None;
        let mut idle = idle_session("43");
        idle.statement = running.statement.clone();
        idle.statement_maintenance = maintenance;
        for (holder, kind, current) in [
            (running, Some(MaintenanceKind::IndexRebuild), Some(SessionStatementContext::CurrentRequest)),
            (unidentified, None, Some(SessionStatementContext::CurrentRequest)),
            (idle, None, None),
        ] {
            let mut waiter = request("42");
            waits_on(&mut waiter, vec![session_owner(&holder)]);
            let graph = graph(&[waiter, holder]);
            let head = graph.chains[0].tree.context.as_ref().unwrap();
            assert_eq!((head.maintenance, head.sql_context), (kind, current));
            assert_eq!((head.elapsed_ms, head.sql.as_deref()), (Some(4000.0), Some("SELECT 43")));
        }
    }

    #[test]
    fn an_idle_head_shows_what_it_ran_last_as_that_and_never_as_what_it_runs() {
        let text = || DefinitionPayload::from_redacted_text("UPDATE orders SET total = ?".into());
        let unread = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
        for (previous, sql, context) in [
            (
                PreviousRequest::Statement { text: text() },
                Some("UPDATE orders SET total = ?"),
                Some(SessionStatementContext::PreviousStatement),
            ),
            (
                PreviousRequest::Code {
                    code: RequestCode {
                        identity: CodeIdentity::new(NativeIdentity::new("last batch")),
                        content: CodeContent::Batch { text: text() },
                        phase: CodePhase::Unknown,
                    },
                },
                Some("UPDATE orders SET total = ?"),
                Some(SessionStatementContext::PriorSessionBatch),
            ),
            (PreviousRequest::Statement { text: unread }, None, None),
        ] {
            let reason = if sql.is_none() { Some(PayloadUnavailable::Restricted) } else { None };
            let mut holder = idle_session("43");
            holder.open_transactions = Some(1);
            holder.previous = Some(previous);
            let mut waiter = request("42");
            waits_on(&mut waiter, vec![session_owner(&holder)]);
            let graph = graph(&[waiter, holder]);
            let head = graph.chains[0].tree.context.as_ref().unwrap();
            assert_eq!((head.sql.as_deref(), head.sql_context, head.sql_unavailable), (sql, context, reason));
            assert!(!graph.chains[0].headline.contains("UPDATE"), "{}", graph.chains[0].headline);
        }
    }

    #[test]
    fn a_head_whose_last_statement_is_left_out_still_says_who_it_is_and_why_the_text_is_missing() {
        let refused = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotUnderstood };
        let mut holder = idle_session("43");
        holder.open_transactions = Some(1);
        holder.previous = Some(PreviousRequest::Statement { text: refused });
        holder.client = Some(ActivityClient {
            application: Some("billing".into()),
            user: Some("app".into()),
            host: Some("web-1".into()),
        });
        let mut waiter = request("42");
        waits_on(&mut waiter, vec![session_owner(&holder)]);
        let graph = graph(&[waiter, holder]);
        let head = graph.chains[0].tree.context.as_ref().unwrap();
        let client = [&head.user, &head.application, &head.host].map(|name| name.as_ref().map(ToString::to_string));
        assert_eq!((head.id.as_str(), client), ("43", ["app", "billing", "web-1"].map(|name| Some(name.into()))));
        assert_eq!((&head.sql, head.sql_context), (&None, None));
        let why = culprit_check_kit::presentation::statement::why_missing(head.sql_unavailable.unwrap()).render();
        assert!(why.starts_with("The SQL text isn't shown because the server may have refused it"), "{why}");
    }

    #[test]
    fn a_blocker_without_a_current_statement_shows_its_code_and_no_statement() {
        let batch = CodeContent::Batch { text: DefinitionPayload::from_redacted_text("SELECT 1; SELECT 2".into()) };
        let module = CodeContent::module(NativeIdentity::new("7"), Some("dbo.close_day".into()), None);
        for content in [batch, module, CodeContent::Unknown] {
            let identity = CodeIdentity::new(NativeIdentity::new("02AB"));
            let code = Some(RequestCode { identity, content, phase: CodePhase::Compiling });
            let mut rows = waiting();
            rows[1].statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
            rows[1].statement_identity = None;
            rows[1].code = code.clone();
            let graph = graph(&rows);
            let head = &graph.chains[0].tree;
            let shown = head.context.as_ref().unwrap();
            assert_eq!((&shown.sql, &shown.code, shown.sql_unavailable), (&None, &code, None));
            let waiter = head.children[0].context.as_ref().unwrap();
            assert!(waiter.sql.is_some() && waiter.code.is_none());
        }
    }

    #[test]
    fn a_saved_owner_is_described_by_what_the_engine_recorded_about_it() {
        let headline = |owner| {
            let mut rows = waiting();
            rows[0].wait.as_mut().unwrap().owners = vec![owner];
            let chain = graph(&rows).chains.remove(0);
            (chain.headline, chain.advice)
        };
        let transaction = |id: &str, owner| headline(ActivityWaitOwner::Transaction { native_id: id.into(), owner });
        let (prepared, advice) = transaction("0", TransactionWaitOwner::Prepared);
        assert_eq!(
            prepared,
            "Prepared-transaction ownership is reported for 1 blocked session; individual transactions remain unresolved."
        );
        assert_eq!(advice, "End it with CUSTOM ROLLBACK.");
        let (active, advice) = transaction("43", TransactionWaitOwner::Active);
        assert_eq!(active, "A transaction is reported as blocking 1 session.");
        assert!(advice.starts_with("Inspect the database’s transaction inventory"), "{advice}");

        let (session, advice) = headline(session_owner(&waiting()[1]));
        assert!(session.starts_with("Session 43 has been running a SELECT statement for 4.0 s"), "{session}");
        assert!(advice.starts_with("Inspect transaction boundaries"), "the saved SQL may not hold the lock: {advice}");
    }
}
