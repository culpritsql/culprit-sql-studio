//! Who had query memory, who waited for it, and what in the plan asks for it.
use super::{Advice, most_important, rows_are_expected, size};
use crate::{plan_cache::definitions::FinishedRuns, source_read::named_statement::MemoryRequests};
use culprit_model::{
    Counter,
    i18n::{Message, MessageValue},
    message,
};
use culprit_mssql_portable::plan::ResourceNeed;

/// `None` if nobody had any of it, or the server didn't say how much.
fn share(requests: &MemoryRequests, say: impl FnOnce(u32, &str, MessageValue) -> Message) -> Option<Message> {
    let largest = requests.largest.as_ref()?;
    Some(say(requests.requests, &largest.session.id, size(requests.kibibytes.get())))
}

pub fn who(holding: &MemoryRequests, waiting: &MemoryRequests) -> Vec<Message> {
    let held = share(holding, |n, session, amount| {
        message!("view.statement_plans.memory.held", n = n, session = session, amount = amount)
    });
    let is_only_waiting = held.is_none();
    let waited = share(waiting, |n, session, amount| match is_only_waiting {
        true => message!("view.statement_plans.memory.waited", n = n, session = session, amount = amount),
        false => message!("view.statement_plans.memory.also_waited", n = n, session = session, amount = amount),
    });
    held.into_iter().chain(waited).collect()
}

pub fn need(need: &ResourceNeed) -> Vec<Message> {
    let mut words = steps(need);
    if let Some(table) = &need.compresses_into {
        words.push(message!("view.statement_plans.needs_columns", table = table));
    }
    words
}

pub fn advice(need: &ResourceNeed) -> Vec<Advice> {
    let mut advice = Vec::new();
    if need.compresses_into.is_some() {
        let action = message!("view.statement_plans.action.columns");
        advice.push(Advice { action, verify: None, limit: None });
    }
    if !need.in_memory.is_empty() {
        advice.push(Advice {
            action: message!("view.statement_plans.action"),
            verify: Some(message!("view.statement_plans.verify")),
            limit: Some(rows_are_expected()),
        });
    }
    advice
}

fn steps(need: &ResourceNeed) -> Vec<Message> {
    if let Some((steps, others)) = most_important(&need.in_memory) {
        let more = others.map(|n| message!("view.statement_plans.needs_more", n = n));
        return [message!("view.statement_plans.needs", steps = steps)].into_iter().chain(more).collect();
    }
    match need.desired_kibibytes.filter(|amount| *amount > 0) {
        Some(amount) => vec![message!("view.statement_plans.needs_unnamed", amount = size(amount))],
        None if need.compresses_into.is_some() => Vec::new(),
        None => vec![message!("view.statement_plans.needs_none")],
    }
}

pub fn earlier(finished: &FinishedRuns) -> Option<Message> {
    let reserved = finished.most_reserved_kibibytes.map(Counter::get).filter(|most| *most > 0)?;
    let used = finished.most_used_kibibytes?.get();
    Some(message!(
        "view.statement_plans.earlier",
        n = finished.runs.get(),
        reserved = size(reserved),
        used = size(used)
    ))
}
