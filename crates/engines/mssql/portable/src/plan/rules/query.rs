use super::predicates::MismatchAdvice;
use super::*;
use culprit_model::i18n::recipe;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

pub(super) fn implicit_conversion(cx: &Cx) -> Vec<Draft> {
    let Some(evidence) = conversion_evidence(cx.plan, cx.policy) else { return Vec::new() };
    let node = evidence.node();
    let text = evidence.expression();
    let effect = evidence.effect();
    let blocks_seek = evidence.blocks_seek();
    let column = Some(evidence.column().to_string());
    let target = Some(evidence.target().to_string());
    let advice = MismatchAdvice::from_evidence(&evidence);
    let impact = node.map_or(0.05, |n| cx.share(n));
    let mut d = Draft::new(
        MssqlPlanRule::ImplicitConversion.id(),
        InsightArea::Query,
        impact,
        node.map(|n| vec![n.id]).unwrap_or_default(),
    );
    // The column and the type it is converted to, where the plan names them.
    let (named, col) = (known(column.is_some()), column.clone().unwrap_or_default());
    let (typed, to) = (known(target.is_some()), target.clone().unwrap_or_default());
    let expression = format::predicate(text);
    if blocks_seek {
        d.floor = Severity::Medium;
        d.title = recipe(|| t!("insight.implicit_conversion.title.blocks_seek", named = named, column = &col));
        d.detail = message!(
            "insight.implicit_conversion.detail.blocks_seek",
            named = MessageValue::keyword(named),
            column = &col,
            typed = MessageValue::keyword(typed),
            target = &to,
            expression = &expression
        );
    } else if let Some(title) = effect.warning_title(&col) {
        d.cap = Severity::Low;
        d.title = title;
        d.detail = Message::paragraph(vec![
            advice.summary_message().unwrap_or_else(|| {
                message!(
                    "insight.implicit_conversion.detail.warning",
                    column = &col,
                    target = &to,
                    expression = &expression
                )
            }),
            effect.consequence_message().expect("a neutral native warning retains its qualified consequence"),
        ]);
    } else if effect == ConversionEffect::Estimates {
        d.cap = Severity::Low;
        d.title = recipe(|| t!("insight.implicit_conversion.title.estimates", named = named, column = &col));
        d.detail = message!(
            "insight.implicit_conversion.detail.estimates",
            named = MessageValue::keyword(named),
            column = &col,
            typed = MessageValue::keyword(typed),
            target = &to,
            expression = &expression
        );
    } else {
        d.cap = Severity::Low;
        d.title = recipe(|| t!("insight.implicit_conversion.title.per_row", named = named, column = &col));
        d.detail = message!(
            "insight.implicit_conversion.detail.per_row",
            named = MessageValue::keyword(named),
            column = &col,
            typed = MessageValue::keyword(typed),
            target = &to,
            expression = &expression
        );
    }
    d.fix = advice.fix_message(column.as_deref(), target.as_deref());
    d.verify = advice.verification_message().unwrap_or_else(|| {
        if blocks_seek {
            message!("insight.implicit_conversion.verify_seek")
        } else {
            message!("insight.implicit_conversion.verify", named = MessageValue::keyword(named), column = &col)
        }
    });
    vec![d]
}

pub(super) fn scalar_udf(cx: &Cx) -> Vec<Draft> {
    let blocks_parallel =
        cx.plan.facts().parallelism_blocker.as_deref() == Some("TSQLUserDefinedFunctionsNotParallelizable");
    let mut out = Vec::new();
    // Time spent in scalar functions, measured apart from the plan's costs (SQL Server 2016 SP2+ actual plans).
    let measured = match (cx.plan.facts().udf_elapsed_ms, elapsed_ms(cx.plan)) {
        (Some(udf), Some(total)) if total > 0.0 => Some((udf, (udf / total).min(1.0))),
        _ => None,
    };
    for n in cx.nodes.iter().filter(|n| !n.facts().user_functions.is_empty()) {
        let names = n.facts().user_functions.join(", ");
        // In a seek's keys a function is worked out once per seek, not per row.
        let in_seek = n.facts().functions_in_seek_only == Some(true);
        let calls =
            if in_seek { n.runs() } else { n.rows_out().max(n.children.first().map_or(0.0, PlanNode::rows_out)) };
        // The plan's costs leave the function's body out, so its own share says little: the measured time does, and
        // without it the number of calls is the evidence.
        let impact = measured.map_or_else(|| cx.share(n), |(_, share)| share);
        let mut d = Draft::new(MssqlPlanRule::ScalarUdf.id(), InsightArea::Query, impact, vec![n.id]);
        if measured.is_none() && calls >= SCAN_ROWS {
            d.floor = Severity::Medium;
        }
        d.title = if in_seek {
            recipe(|| t!("insight.scalar_udf.title.per_seek", names = &names, n = calls, calls = format::count(calls)))
        } else {
            recipe(|| t!("insight.scalar_udf.title.per_row", names = &names, n = calls, calls = format::count(calls)))
        };
        d.detail = Message::paragraph(vec![
            if blocks_parallel {
                message!("insight.scalar_udf.detail.per_row_serial")
            } else {
                message!("insight.scalar_udf.detail.per_row")
            },
            match measured {
                Some((ms, share)) => message!(
                    "insight.scalar_udf.detail.measured",
                    time = MessageValue::Duration(ms),
                    share = MessageValue::Percent(share)
                ),
                None => message!("insight.scalar_udf.detail.unmeasured"),
            },
        ]);
        d.fix = message!("insight.scalar_udf.fix");
        d.verify = message!("insight.scalar_udf.verify");
        out.push(d);
    }
    if out.is_empty() && blocks_parallel {
        let mut d = Draft::new(MssqlPlanRule::ScalarUdf.id(), InsightArea::Query, 0.1, vec![cx.plan.root.id]);
        d.fixed_weight = true;
        d.subtree = true;
        d.floor = Severity::Medium;
        d.title = recipe(|| t!("insight.scalar_udf.serial.title"));
        d.detail = message!("insight.scalar_udf.serial.detail");
        d.fix = message!("insight.scalar_udf.serial.fix");
        d.verify = message!("insight.scalar_udf.serial.verify");
        out.push(d);
    }
    out
}

pub(super) fn optimizer_limits(cx: &Cx) -> Vec<Draft> {
    let mut out = Vec::new();
    let facts = cx.plan.facts();
    if let Some(limit) = facts.optimization_early_abort.as_deref().and_then(OptimizationLimit::from_native) {
        let mut d = Draft::new(MssqlPlanRule::OptimizerTimeout.id(), InsightArea::Query, 0.1, vec![cx.plan.root.id]);
        // TimeOut is an optimizer task threshold, not elapsed time or a client execution timeout. Neither native
        // limit proves the selected plan is poor or identifies an incident-time compiler-memory owner.
        // https://learn.microsoft.com/troubleshoot/sql/database-engine/performance/troubleshoot-optimizer-timeout-performance
        d.fixed_weight = true;
        d.subtree = true;
        d.cap = Severity::Low;
        let (title, detail, fix) = match limit {
            OptimizationLimit::SearchBudget => (
                recipe(|| t!("insight.optimizer_timeout.title")),
                message!("insight.optimizer_timeout.detail.search_budget"),
                message!("insight.optimizer_timeout.fix.search_budget"),
            ),
            OptimizationLimit::CompilerMemory => (
                recipe(|| t!("insight.optimizer_timeout.title_memory")),
                message!("insight.optimizer_timeout.detail.compiler_memory"),
                message!("insight.optimizer_timeout.fix.compiler_memory"),
            ),
        };
        d.title = title;
        let mut context = vec![detail];
        context.extend(optimizer_compilation_context(facts));
        d.detail = Message::paragraph(context);
        d.fix = fix;
        d.verify = message!("insight.optimizer_timeout.verify");
        out.push(d);
    }
    if cx.plan.facts().cardinality_estimator == Some(70) {
        let mut d = Draft::new(MssqlPlanRule::LegacyCe.id(), InsightArea::Server, 0.02, vec![cx.plan.root.id]);
        d.fixed_weight = true;
        d.subtree = true;
        d.cap = Severity::Low;
        d.title = recipe(|| t!("insight.legacy_ce.title"));
        d.detail = message!("insight.legacy_ce.detail");
        d.fix = message!("insight.legacy_ce.fix");
        d.verify = message!("insight.legacy_ce.verify");
        out.push(d);
    }
    out
}

fn optimizer_compilation_context(facts: &PlanFacts) -> Vec<Message> {
    let mut context = Vec::new();
    if let Some(elapsed) = facts.compile_ms.and_then(culprit_model::plan_facts::nonnegative) {
        context.push(message!("insight.optimizer_timeout.context.elapsed", elapsed = MessageValue::Duration(elapsed)));
    }
    if let Some(cpu) = facts.compile_cpu_ms.and_then(culprit_model::plan_facts::nonnegative) {
        context.push(message!("insight.optimizer_timeout.context.cpu", cpu = MessageValue::Duration(cpu)));
    }
    if let Some(memory) = facts.compile_memory_kb.and_then(culprit_model::plan_facts::nonnegative) {
        context.push(message!(
            "insight.optimizer_timeout.context.memory",
            memory = message!("common.bytes.kib", n = MessageValue::Digits(memory.to_string()))
        ));
    }
    context
}

pub(super) fn remote_query(cx: &Cx) -> Vec<Draft> {
    cx.nodes
        .iter()
        .filter(|n| n.op.starts_with("Remote"))
        .take(1)
        .map(|n| {
            let mut d = Draft::new(MssqlPlanRule::RemoteQuery.id(), InsightArea::Query, cx.subtree(n), vec![n.id]);
            d.cap = Severity::Medium;
            // Remote Insert, Update and Delete send rows the other way: each one is a round trip to the other server.
            let writes = ["Remote Insert", "Remote Update", "Remote Delete"].contains(&n.op.as_str());
            if writes {
                let rows = n.children.first().map_or_else(|| n.rows_out(), PlanNode::rows_out);
                d.title = recipe(|| {
                    t!("insight.remote_query.writes.title", n = plural_n(rows), count = rows_text(rows), op = &n.op)
                });
                d.detail = message!("insight.remote_query.writes.detail");
                d.fix = message!("insight.remote_query.writes.fix");
                d.verify = message!("insight.remote_query.writes.verify");
            } else {
                let rows = n.rows_out();
                d.title =
                    recipe(|| t!("insight.remote_query.reads.title", n = plural_n(rows), count = rows_text(rows)));
                d.detail = message!("insight.remote_query.reads.detail");
                d.fix = message!("insight.remote_query.reads.fix");
                d.verify = message!("insight.remote_query.reads.verify");
            }
            d
        })
        .collect()
}

enum OptimizationLimit {
    SearchBudget,
    CompilerMemory,
}

impl OptimizationLimit {
    fn from_native(reason: &str) -> Option<Self> {
        match reason {
            "TimeOut" => Some(Self::SearchBudget),
            "MemoryLimitExceeded" => Some(Self::CompilerMemory),
            _ => None,
        }
    }
}

pub(super) fn parallelism_blocked(cx: &Cx) -> Vec<Draft> {
    // The plan doesn't carry the server's cost threshold for parallelism; the snapshot's settings may
    // ([`COST_THRESHOLD`]). Without them, below its default (5) no setting would make the plan parallel, and only above
    // the 50 it's commonly raised to does running serially say much.
    const DEFAULT_THRESHOLD: f64 = 5.0;
    const COMMON_THRESHOLD: f64 = 50.0;
    let facts = cx.plan.facts();
    let Some(reason) = facts.parallelism_blocker.as_deref() else { return Vec::new() };
    let cost = cx.plan.total_cost;
    let threshold = facts.cost_threshold_for_parallelism;
    // A threshold still at its default is one Culprit's own advice raises to the common 50
    // (config:cost-threshold-for-parallelism): a plan under that would stay on one CPU once it is raised, so removing
    // what keeps it serial now is no advice to give beside it. One answer for both findings.
    let bar = match threshold {
        Some(t) if t <= DEFAULT_THRESHOLD => COMMON_THRESHOLD,
        Some(t) => t,
        None => DEFAULT_THRESHOLD,
    };
    if reason == "TSQLUserDefinedFunctionsNotParallelizable" || cost < bar {
        return Vec::new();
    }
    // Which MAXDOP is 1: the statement's own hint, or the database's or the server's setting as the snapshot read them.
    let hints = cx.policy.query_work().statement_hints(cx.plan);
    let hinted = hints.is_some_and(|hints| hints.maxdop_one);
    let (database, server) = (facts.database_maxdop, facts.server_maxdop);
    // Which setting keeps MAXDOP at 1, as far as the plan and the snapshot say.
    let maxdop = if hinted {
        Maxdop::Hint
    } else if database == Some(1) {
        Maxdop::Database
    } else if database.is_none_or(|d| d == 0) && server == Some(1) {
        Maxdop::Server
    } else if database.is_some() && server.is_some() && hints.is_some() {
        Maxdop::Elsewhere
    } else {
        Maxdop::Unknown
    };
    let mut d =
        Draft::new(MssqlPlanRule::ParallelismBlocked.id(), InsightArea::Parallelism, 0.1, vec![cx.plan.root.id]);
    d.fixed_weight = true;
    d.subtree = true;
    d.cap = if cost >= COMMON_THRESHOLD { Severity::Medium } else { Severity::Low };
    // SQL Server's own reason on a plan expensive enough to go parallel is Medium; a cheap one's is Low.
    d.floor = d.cap;
    d.title = match reason {
        "MaxDOPSetToOne" => match maxdop {
            Maxdop::Hint => recipe(|| t!("insight.parallelism_blocked.title.maxdop_hint")),
            Maxdop::Database => recipe(|| t!("insight.parallelism_blocked.title.maxdop_database")),
            Maxdop::Server => recipe(|| t!("insight.parallelism_blocked.title.maxdop_server")),
            Maxdop::Elsewhere => recipe(|| t!("insight.parallelism_blocked.title.maxdop_elsewhere")),
            Maxdop::Unknown => recipe(|| t!("insight.parallelism_blocked.title.maxdop_unknown")),
        },
        "EstimatedDOPIsOne" => recipe(|| t!("insight.parallelism_blocked.title.one_cpu")),
        "NoParallelPlansInDesktopOrExpressEdition" => recipe(|| t!("insight.parallelism_blocked.title.edition")),
        "CouldNotGenerateValidParallelPlan" => recipe(|| t!("insight.parallelism_blocked.title.no_valid_plan")),
        "NonParallelizableIntrinsicFunction" => recipe(|| t!("insight.parallelism_blocked.title.intrinsic_function")),
        "TableVariableTransactionsDoNotSupportParallelNestedTransaction" => {
            recipe(|| t!("insight.parallelism_blocked.title.table_variable"))
        }
        "NoParallelForMemoryOptimizedTables" => recipe(|| t!("insight.parallelism_blocked.title.memory_optimized")),
        "UpdatingWritebackVariable" => recipe(|| t!("insight.parallelism_blocked.title.writeback_variable")),
        "CLRUserDefinedFunctionRequiresDataAccess" => recipe(|| t!("insight.parallelism_blocked.title.clr_function")),
        _ => {
            let reason = MessageValue::one_of(reason, crate::plan::redaction::NON_PARALLEL_REASONS);
            message!("insight.parallelism_blocked.title.reported", reason = reason)
        }
    };
    // The plan's estimated cost and the thresholds, as whole numbers.
    let whole = |v: f64| MessageValue::Digits(format!("{v:.0}"));
    d.detail = match threshold {
        Some(t) if t <= DEFAULT_THRESHOLD => message!(
            "insight.parallelism_blocked.detail.default_threshold",
            cost = whole(cost),
            threshold = whole(t),
            common = whole(COMMON_THRESHOLD)
        ),
        Some(t) => message!("insight.parallelism_blocked.detail.threshold", cost = whole(cost), threshold = whole(t)),
        None => Message::paragraph(vec![
            message!("insight.parallelism_blocked.detail.cost", cost = whole(cost)),
            if cost >= COMMON_THRESHOLD {
                message!("insight.parallelism_blocked.detail.unknown_threshold_passed")
            } else {
                message!("insight.parallelism_blocked.detail.unknown_threshold")
            },
        ]),
    };
    d.fix = match reason {
        "MaxDOPSetToOne" => match maxdop {
            Maxdop::Hint => message!("insight.parallelism_blocked.fix.maxdop_hint"),
            Maxdop::Database => message!("insight.parallelism_blocked.fix.maxdop_database"),
            Maxdop::Server => message!("insight.parallelism_blocked.fix.maxdop_server"),
            Maxdop::Elsewhere => message!("insight.parallelism_blocked.fix.maxdop_elsewhere"),
            Maxdop::Unknown => message!("insight.parallelism_blocked.fix.maxdop_unknown"),
        },
        _ => message!("insight.parallelism_blocked.fix.other"),
    };
    d.verify = message!("insight.parallelism_blocked.verify");
    vec![d]
}

enum Maxdop {
    /// The statement's own OPTION (MAXDOP 1).
    Hint,
    /// The database's MAXDOP.
    Database,
    /// The server's max degree of parallelism, the database leaving it to the server.
    Server,
    /// Neither, though both are known: a Query Store hint, a workload group, or a setting changed since.
    Elsewhere,
    /// The snapshot doesn't say.
    Unknown,
}
