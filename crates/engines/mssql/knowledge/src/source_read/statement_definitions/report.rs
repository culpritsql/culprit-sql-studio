//! Who had the resource that ran short, and what in the plan of the statement asks for it. A plan says what the server
//! expected, so no sentence here says that an estimate was wrong.
use super::{SelectedStatement, StatementDefinitionsAnswer};
use crate::{
    facts::MssqlFact,
    plan_cache::definitions::{FinishedRuns, MssqlStatementPlan},
    query_store::statement_report::why_unavailable,
    source_read::named_statement::{MemoryRequests, StatementShare},
};
use culprit_model::{
    Counter, Result, SourceState,
    derived_diagnosis::DerivedClaimKind,
    i18n::{Message, MessageValue},
    locate_error, message,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_portable::plan::{KeepingStep, ResourceNeed, resource_need};
use culprit_protocol::{CollectionStop, DiagnosticEvidenceRef, derived_diagnosis::explanation::IncidentExplanation};

/// The largest ones explain the memory. More of them hide it.
const MOST_SHOWN_STEPS: usize = 3;

fn size(kibibytes: u64) -> MessageValue {
    MessageValue::Bytes(kibibytes as f64 * 1024.0)
}

/// `None` if nobody had any of it, or the server didn't say how much.
fn share(requests: &MemoryRequests, say: impl FnOnce(u32, &str, MessageValue) -> Message) -> Option<Message> {
    let largest = requests.largest.as_ref()?;
    Some(say(requests.requests, &largest.session.id, size(requests.kibibytes.get())))
}

fn who(had: &StatementShare) -> impl Iterator<Item = Message> {
    let StatementShare::QueryMemory { holding, waiting } = had;
    let held = share(holding, |n, session, amount| {
        message!("view.statement_plans.memory.held", n = n, session = session, amount = amount)
    });
    let is_only_waiting = held.is_none();
    let waited = share(waiting, |n, session, amount| match is_only_waiting {
        true => message!("view.statement_plans.memory.waited", n = n, session = session, amount = amount),
        false => message!("view.statement_plans.memory.also_waited", n = n, session = session, amount = amount),
    });
    held.into_iter().chain(waited)
}

fn step(step: &KeepingStep) -> Message {
    let (node, rows) = (step.node, MessageValue::Count(step.rows));
    let width = MessageValue::Bytes(step.row_bytes as f64);
    if step.tables.is_empty() {
        return message!("view.statement_plans.step", operator = &step.name, node = node, rows = rows, width = width);
    }
    let tables = MessageValue::list(&step.tables);
    message!(
        "view.statement_plans.step.of",
        operator = &step.name,
        node = node,
        rows = rows,
        width = width,
        tables = tables
    )
}

fn need(need: &ResourceNeed) -> Vec<Message> {
    let mut words = steps(need);
    if let Some(table) = &need.compresses_into {
        words.push(message!("view.statement_plans.needs_columns", table = table));
    }
    words
}

fn steps(need: &ResourceNeed) -> Vec<Message> {
    if need.steps.is_empty() {
        return match need.desired_kibibytes.filter(|amount| *amount > 0) {
            Some(amount) => vec![message!("view.statement_plans.needs_unnamed", amount = size(amount))],
            None if need.compresses_into.is_some() => Vec::new(),
            None => vec![message!("view.statement_plans.needs_none")],
        };
    }
    let shown = need.steps.iter().take(MOST_SHOWN_STEPS).map(step).collect();
    let mut words = vec![message!("view.statement_plans.needs", steps = Message::list(shown))];
    let others = need.steps.len().saturating_sub(MOST_SHOWN_STEPS);
    if others > 0 {
        words.push(message!("view.statement_plans.needs_more", n = others));
    }
    words
}

fn earlier(finished: &FinishedRuns) -> Option<Message> {
    let reserved = finished.most_reserved_kibibytes.map(Counter::get).filter(|most| *most > 0)?;
    let used = finished.most_used_kibibytes?.get();
    Some(message!(
        "view.statement_plans.earlier",
        n = finished.runs.get(),
        reserved = size(reserved),
        used = size(used)
    ))
}

/// The words about a plan, and what it needs if it could be read.
fn plan(found: &MssqlStatementPlan) -> (Vec<Message>, Option<ResourceNeed>) {
    let needed = match &found.plan.payload {
        DefinitionPayload::Available { text, .. } => resource_need(text),
        DefinitionPayload::Unavailable { .. } => None,
    };
    let mut words = match &found.plan.payload {
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing } => {
            vec![message!("view.statement_plans.gone")]
        }
        DefinitionPayload::Unavailable { reason } => {
            vec![message!("view.statement_plans.unavailable", reason = why_unavailable(*reason))]
        }
        DefinitionPayload::Available { .. } => {
            needed.as_ref().map_or_else(|| vec![message!("view.statement_plans.unreadable")], need)
        }
    };
    words.extend(found.finished_runs.as_ref().and_then(earlier));
    (words, needed)
}

impl StatementDefinitionsAnswer {
    /// The server has no plan for it. After a read that didn't end, nobody knows that.
    fn without_plan(&self, statement: &SelectedStatement) -> Option<Message> {
        let is_missing = statement.plan.is_none();
        is_missing.then(|| match self.source_state {
            SourceState::Collected | SourceState::Empty => message!("view.statement_plans.gone"),
            SourceState::Partial | SourceState::Unavailable | SourceState::NotApplicable => {
                message!("view.statement_plans.not_read")
            }
        })
    }

    /// Whoever took the memory is known without the plans, so one that this copy of the archive doesn't have takes nothing
    /// back.
    pub fn explained_from<'r, Request: 'r, Source: 'r, Row: 'r>(
        &self,
        fact: impl Fn(&DiagnosticEvidenceRef) -> Result<Option<&'r MssqlFact<Request, Source, Row>>>,
    ) -> Result<IncidentExplanation> {
        let mut plans = Vec::new();
        for receipt in self.plans() {
            match fact(receipt)? {
                Some(MssqlFact::MssqlStatementPlan(plan)) => plans.push((receipt, plan.as_ref())),
                Some(_) => return Err(locate_error!(CollectionStop::InvalidPage.error())),
                None => {}
            }
        }
        Ok(self.explanation(&plans))
    }

    fn explanation(&self, plans: &[(&DiagnosticEvidenceRef, &MssqlStatementPlan)]) -> IncidentExplanation {
        let mut incident = IncidentExplanation::default();
        let mut needs = Vec::new();
        for statement in &self.statements {
            let mut words: Vec<_> = who(&statement.named.had).collect();
            words.extend(self.without_plan(statement));
            if let Some((_, found)) = plans.iter().find(|(receipt, _)| statement.plan.as_ref() == Some(*receipt)) {
                let (about_the_plan, needed) = plan(found);
                words.extend(about_the_plan);
                needs.extend(needed);
            }
            incident.claim(DerivedClaimKind::Observed, Message::paragraph(words));
        }
        if needs.iter().any(|need| need.compresses_into.is_some()) {
            incident.append_action_message(message!("view.statement_plans.action.columns"));
        }
        if needs.iter().any(|need| !need.steps.is_empty()) {
            incident.append_action_message(message!("view.statement_plans.action"));
            incident.append_verify_message(message!("view.statement_plans.verify"));
            incident.limitations.push(message!("view.statement_plans.limit"));
        }
        incident
    }

    /// Without the rows, a saved incident still says who had how much.
    pub fn incident_history_words(&self) -> impl Iterator<Item = Message> {
        self.statements.iter().map(|statement| {
            Message::paragraph(who(&statement.named.had).chain(self.without_plan(statement)).collect())
        })
    }
}

#[cfg(test)]
mod tests;
