//! Runtime progress of a statement that is still running, specialized over Core union types.

pub type QueryProgress = culprit_protocol::query_progress::QueryProgress<
    culprit_portable_roster::BuiltinPlan,
    crate::telemetry::CurrentRequestWorkSnapshot,
    RequestPageReport,
>;

pub type RequestPageReport = culprit_mssql_portable::reports::page_reads::PageServerReadExplanation;

/// What the count of pages that a running statement read says. Nothing else goes into these sentences.
pub fn explain_page_reads(pages: &str, engine: culprit_model::Engine) -> culprit_model::Result<RequestPageReport> {
    crate::native_spec(engine).requests().explain_pages(pages)
}

/// Validate and present a live [`QueryProgress`] reply under the admitted engine and roster (`W5`).
pub fn present_query_progress_in(
    progress: QueryProgress,
    session: &str,
    engine: culprit_model::Engine,
    roster: &culprit_model::Roster,
) -> culprit_model::error::Result<QueryProgress> {
    present_query_progress_with(progress, session, engine, roster, || {})
}

/// Variant of [`present_query_progress_in`] allowing callers or unit tests to observe plan-view projection passes.
pub fn present_query_progress_with(
    mut progress: QueryProgress,
    session: &str,
    engine: culprit_model::Engine,
    roster: &culprit_model::Roster,
    on_plan_presented: impl FnOnce(),
) -> culprit_model::error::Result<QueryProgress> {
    use culprit_model::{EngineRefusal, OwnerVisitor, OwnerWalkError, engine_access::EngineAccess, error::Error, t};
    use culprit_portable_roster::PlanView;

    let invalid = || Error::invalid(t!("collection.invalid_source"));
    let walk_error = |error: OwnerWalkError| match error {
        OwnerWalkError::DepthLimit => Error::from(EngineRefusal::DepthLimit),
        OwnerWalkError::Refused | OwnerWalkError::InvalidContext | OwnerWalkError::ClaimLimit => {
            Error::from(EngineRefusal::InvalidSource)
        }
    };

    if progress.session != session
        || progress.estimate.as_ref().is_some_and(|estimate| !(0.0..=1.0).contains(&estimate.fraction()))
    {
        return Err(invalid());
    }
    if progress
        .plan
        .as_ref()
        .is_some_and(|plan| plan.depth() > usize::from(culprit_model::engine_owners::MAX_OWNER_DEPTH - 3))
    {
        return Err(culprit_model::plan::too_deep());
    }
    if let Some(point) = &progress.session_context
        && (!point.is_valid()
            || point.session != progress.session
            || progress.current_work.is_some()
            || progress.plan.is_some()
            || !progress.nodes.is_empty()
            || progress.estimate.is_some())
    {
        return Err(invalid());
    }
    progress.current_work_report = None;
    progress.page_server_reads_report = None;
    OwnerVisitor::walk(&progress, &mut |_| true).map_err(walk_error)?;

    let owner = EngineAccess::admitted(engine);
    owner.require_owner(&progress.engine)?;
    OwnerVisitor::walk(&(&progress.current_work, &progress.session_context), &mut |id| *id == engine.id())
        .map_err(walk_error)?;

    let plan_policy = if let Some(plan) = &progress.plan {
        require_plan_owner(plan)?;
        if plan.engine_id() != &progress.engine {
            None
        } else if let Ok(plan_engine) = roster.resolve(&plan.engine) {
            roster.admit_value(plan)?;
            Some(plan_engine.plan_policy())
        } else {
            None
        }
    } else {
        None
    };

    if plan_policy.is_none() && progress.plan.take().is_some() {
        progress.request_key = None;
        progress.nodes.clear();
    }
    if progress.session_context.is_some() {
        progress.request_key = None;
    }

    if let Some(captured) = &progress.current_work {
        let profile = engine.spec();
        let report = crate::analysis::current_request_work::explain(captured, true)?;
        if report.entries.iter().any(|point| {
            let s = &point.actor.session;
            profile.live_session_id(&s.id, &s.generation) != progress.session
        }) {
            return Err(invalid());
        }
        progress.request_key = if progress.running == Some(true) {
            report
                .entries
                .first()
                .and_then(|point| captured.context.request_key(&point.actor, &point.statement_identity))
        } else {
            None
        };
        progress.current_work_report = Some(Box::new(report));
    }

    if progress.running != Some(true) || progress.session_context.is_some() {
        progress.page_server_reads = None;
    } else if let Some(pages) = progress.page_server_reads.as_deref() {
        progress.page_server_reads_report = Some(Box::new(explain_page_reads(pages, engine)?));
    }

    let waits = crate::native_spec(engine).wait_rules();
    progress.wait_class = progress.wait.as_deref().and_then(|wait| waits.class(wait));
    progress.summarize_nodes();
    if progress.running != Some(true) {
        progress.request_key = None;
        progress.plan = None;
    }
    if let (Some(plan), Some(policy)) = (&mut progress.plan, plan_policy) {
        let view = PlanView::open(plan, policy)?;
        on_plan_presented();
        let projected = culprit_plans::view::present_progress_plan_in(
            crate::analysis::plan_presentation::PlanInput::from_view(view).portable(),
        );
        plan.edit_portable(|plan| {
            plan.view = Some(projected);
            Ok(())
        })?;
    }
    Ok(progress)
}

/// Ensure every nested owner claim inside `plan` matches `plan.engine`.
pub fn require_plan_owner(plan: &culprit_portable_roster::BuiltinPlan) -> culprit_model::error::Result<()> {
    use culprit_model::{EngineRefusal, OwnerVisitor, OwnerWalkError};
    OwnerVisitor::walk(plan, &mut |id| *id == plan.engine).map_err(|error| match error {
        OwnerWalkError::DepthLimit => EngineRefusal::DepthLimit.into(),
        OwnerWalkError::Refused | OwnerWalkError::InvalidContext | OwnerWalkError::ClaimLimit => {
            EngineRefusal::InvalidSource.into()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::QueryProgress;
    use culprit_model::Properties;
    use culprit_model::actual::{NodeProgress, NodeState};
    use culprit_model::plan::{NodeKind, PlanKind, PlanNode};
    use culprit_portable_roster::BuiltinPlan as Plan;

    #[test]
    fn a_running_statement_says_what_kind_of_waiting_its_engine_calls_it() {
        use culprit_model::waits::WaitClass::*;
        use culprit_portable_roster::engine_ids::*;
        let roster = culprit_portable_roster::builtin_roster();
        for (engine, wait, class) in [
            (POSTGRES, "LWLock: WALWrite", Some(Log)),
            (POSTGRES, "LWLock: BufferMapping", Some(Latch)),
            (POSTGRES, "Lock: transactionid", Some(Lock)),
            (POSTGRES, "IPC: ExecuteGather", Some(Parallelism)),
            (POSTGRES, "IPC: SyncRep", None),
            (MSSQL, "RESOURCE_SEMAPHORE", Some(Memory)),
            (MSSQL, "RESOURCE_SEMAPHORE_QUERY_COMPILE", Some(Compilation)),
            (MSSQL, "RESOURCE_SEMAPHORE_MUTEX", None),
            (MYSQL, "wait/synch/mutex/innodb/lock_mutex", Some(Latch)),
            (MYSQL, "wait/lock/table/sql/handler", Some(Lock)),
            (YUGABYTE, "RPCWait: CatalogRead", Some(Rpc)),
            (YUGABYTE, "WaitOnCondition: LockedBatchEntry_Lock", Some(Lock)),
            (YUGABYTE, "Timeout: PgSleep", None),
        ] {
            let owner = roster.require(&engine).unwrap();
            let mut read = QueryProgress::unobserved("7", engine, "2026-10-11T12:00:00Z".into());
            read.wait = Some(wait.into());
            let shown = super::present_query_progress_in(read, "7", owner, &roster).unwrap();
            assert_eq!(shown.wait_class, class, "{wait}");
        }
    }

    fn node(id: u32, time: f64, est: f64, act: f64, cost: f64, children: Vec<PlanNode>) -> PlanNode {
        PlanNode {
            names: Default::default(),
            facts: Default::default(),
            id,
            op: format!("op{id}"),
            kind: NodeKind::Other,
            detail: None,
            object: None,
            index: None,
            seek_predicate: None,
            predicate: None,
            est_rows: est,
            est_executions: 1.0,
            act_rows: Some(act),
            act_executions: Some(1.0),
            rows_read: None,
            table_rows: None,
            subtree_cost: cost,
            self_cost: cost,
            act_time_ms: Some(time),
            runtime: None,
            warnings: vec![],
            props: Properties::new(),
            children,
        }
    }

    fn plan(root: PlanNode) -> Plan {
        Plan::new(culprit_model::plan::PortablePlan {
            facts: Default::default(),
            view: None,
            engine: culprit_portable_roster::engine_ids::POSTGRES,
            kind: PlanKind::Actual,
            statement: None,
            total_cost: 10.0,
            root,
            warnings: vec![],
            index_hints: vec![],
            props: Properties::new(),
            raw: None,
            insights: None,
        })
        .unwrap()
    }

    #[test]
    fn progress_weights_operators_by_cost() {
        let p = plan(node(0, 0.0, 1.0, 0.0, 1.0, vec![node(1, 0.0, 1000.0, 0.0, 9.0, vec![])]));
        let mut progress = QueryProgress::unobserved("52", p.engine.clone(), String::new());
        progress.running = Some(true);
        progress.plan = Some(p);
        progress.nodes = vec![
            NodeProgress {
                node_id: 0,
                state: NodeState::Running,
                rows: Some(0.0),
                est_rows: Some(1.0),
                elapsed_ms: Some(400.0),
                cpu_ms: None,
                logical_reads: None,
                fraction: None,
                over_estimate: None,
            },
            NodeProgress {
                node_id: 1,
                state: NodeState::Running,
                rows: Some(500.0),
                est_rows: Some(1000.0),
                elapsed_ms: Some(390.0),
                cpu_ms: None,
                logical_reads: None,
                fraction: None,
                over_estimate: None,
            },
        ];
        progress.summarize_nodes();
        let pct = progress.estimate.as_ref().unwrap().fraction();
        assert!((pct - 0.45).abs() < 0.01, "{pct}");
        assert_eq!(progress.hot_node, Some(1), "the scan does the work; the root only waits on it");
        assert_eq!(
            progress.nodes[1].fraction,
            Some(0.5),
            "every surface shows the step's own progress from the record"
        );
        assert_eq!(progress.nodes[1].over_estimate, None);

        let command =
            culprit_protocol::query_progress::StatementEstimate::Command { fraction: 0.3, basis: "native".into() };
        progress.estimate = Some(command.clone());
        progress.summarize_nodes();
        assert_eq!(progress.estimate, Some(command));
        progress.estimate = None;
        for id in [0, 27] {
            let mut ambiguous = progress.clone();
            ambiguous.nodes[1].node_id = id;
            ambiguous.summarize_nodes();
            assert!(ambiguous.estimate.is_none() && ambiguous.hot_node.is_none() && ambiguous.nodes.is_empty());
        }
        progress.running = Some(false);
        progress.summarize_nodes();
        assert!(progress.estimate.is_none() && progress.hot_node.is_none() && progress.nodes.is_empty());
    }
}
