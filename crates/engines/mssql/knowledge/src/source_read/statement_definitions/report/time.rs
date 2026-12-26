//! A request that had run for long and was no longer at its statement when Culprit looked closer: what the server had
//! expected of the plan, and how the run ended, if the server counted it.
use super::{Advice, MOST_SHOWN_STEPS};
use crate::{
    plan_cache::definitions::{FinishedRuns, LastRun},
    source_read::named_statement::{EndedRun, RunOfRequest},
};
use culprit_model::{
    Counter,
    i18n::{Message, MessageValue},
    message,
    plan::{PlanNode, PortablePlan},
};

/// A step with less of the expected work isn't worth a look.
const SMALLEST_SHOWN_SHARE: f64 = 0.05;

pub fn who(ended: &EndedRun) -> Message {
    let time = MessageValue::Duration(ended.ran_for_ms.get() as f64);
    message!("view.statement_plans.time.ended", session = &ended.request.session.id, time = time)
}

/// The steps for which the server expected the most work. `None` if the plan has no costs.
pub fn expected_work(plan: &PortablePlan) -> Option<Message> {
    let mut steps: Vec<_> = plan.nodes().into_iter().map(|step| (step, plan.cost_share(step))).collect();
    steps.retain(|(_, share)| *share >= SMALLEST_SHOWN_SHARE);
    steps.sort_by(|(one, less), (other, more)| more.total_cmp(less).then(one.id.cmp(&other.id)));
    let shown =
        steps.into_iter().take(MOST_SHOWN_STEPS).map(|(step, share)| step_with(step, share)).collect::<Vec<_>>();
    (!shown.is_empty()).then(|| message!("view.statement_plans.time.steps", steps = Message::list(shown)))
}

fn step_with(step: &PlanNode, share: f64) -> Message {
    let operator = match &step.detail {
        Some(detail) => format!("{} ({detail})", step.op),
        None => step.op.clone(),
    };
    let (node, share) = (step.id, MessageValue::Percent(share));
    match &step.object {
        Some(table) => {
            message!(
                "view.statement_plans.time.step.of",
                operator = operator,
                node = node,
                table = table,
                share = share
            )
        }
        None => message!("view.statement_plans.time.step", operator = operator, node = node, share = share),
    }
}

pub fn how_it_ended(ended: &EndedRun, finished: Option<&FinishedRuns>) -> Message {
    match ended.run_in(finished) {
        RunOfRequest::Counted(run) => message!("view.statement_plans.time.counted", work = Message::list(work(run))),
        RunOfRequest::NotCounted => message!("view.statement_plans.time.not_counted"),
        RunOfRequest::Unknown => message!("view.statement_plans.time.other_run"),
    }
}

/// What a run took, as far as the server says it.
fn work(run: &LastRun) -> Vec<Message> {
    let time = |count: Counter| MessageValue::Duration(count.get() as f64 / 1000.0);
    let count = |count: Counter| MessageValue::Count(count.get() as f64);
    let mut words = vec![message!("view.statement_plans.time.took", time = time(run.elapsed_us))];
    words.extend(run.cpu_us.map(|cpu| message!("view.statement_plans.time.cpu", time = time(cpu))));
    words.extend(run.logical_reads.map(|pages| message!("view.statement_plans.time.pages", pages = count(pages))));
    words.extend(run.reads.map(|pages| message!("view.statement_plans.time.from_disk", pages = count(pages))));
    words.extend(run.rows_returned.map(|rows| message!("view.statement_plans.time.rows", rows = count(rows))));
    words
}

pub fn advice() -> Advice {
    Advice {
        action: message!("view.statement_plans.time.action"),
        verify: Some(message!("view.statement_plans.time.verify")),
        limit: Some(message!("view.statement_plans.time.expected")),
    }
}
