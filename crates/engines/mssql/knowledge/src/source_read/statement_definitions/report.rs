//! Who had the resource that ran short, and what in the plan of the statement asks for it. A plan says what the server
//! expected, so no sentence here says that an estimate was wrong.
use super::{SelectedStatement, StatementDefinitionsAnswer};
use crate::{
    facts::MssqlFact, plan_cache::definitions::MssqlStatementPlan, query_store::statement_report::why_unavailable,
    source_read::named_statement::StatementShare,
};
use culprit_model::{
    Result, SourceState,
    derived_diagnosis::DerivedClaimKind,
    i18n::{Message, MessageValue},
    locate_error, message,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_portable::plan::{KeepingStep, ResourceNeed, resource_need};
use culprit_protocol::{CollectionStop, DiagnosticEvidenceRef, derived_diagnosis::explanation::IncidentExplanation};

mod memory;
mod tempdb;

/// The largest ones explain the most. More of them hide it.
const MOST_SHOWN_STEPS: usize = 3;

fn size(kibibytes: u64) -> MessageValue {
    MessageValue::Bytes(kibibytes as f64 * 1024.0)
}

fn who(had: &StatementShare) -> Vec<Message> {
    match had {
        StatementShare::QueryMemory { holding, waiting } => memory::who(holding, waiting),
        StatementShare::TemporarySpace(share) => vec![tempdb::who(share)],
    }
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

/// The largest steps, and how many more there are. `None` if there is no step at all.
fn most_important(steps: &[KeepingStep]) -> Option<(Message, Option<usize>)> {
    let shown = steps.iter().take(MOST_SHOWN_STEPS).map(step).collect::<Vec<_>>();
    let others = steps.len().checked_sub(MOST_SHOWN_STEPS).filter(|others| *others > 0);
    (!shown.is_empty()).then(|| (Message::list(shown), others))
}

/// The words about a plan, and what it needs if it could be read.
fn plan(found: &MssqlStatementPlan, had: &StatementShare) -> (Vec<Message>, Option<ResourceNeed>) {
    let needed = match &found.plan.payload {
        DefinitionPayload::Available { text, .. } => resource_need(text),
        DefinitionPayload::Unavailable { .. } => None,
    };
    let mut words = match (&found.plan.payload, &needed, had) {
        (DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing }, ..) => {
            vec![message!("view.statement_plans.gone")]
        }
        (DefinitionPayload::Unavailable { reason }, ..) => {
            vec![message!("view.statement_plans.unavailable", reason = why_unavailable(*reason))]
        }
        (DefinitionPayload::Available { .. }, None, _) => vec![message!("view.statement_plans.unreadable")],
        (_, Some(needed), StatementShare::QueryMemory { .. }) => memory::need(needed),
        (_, Some(needed), StatementShare::TemporarySpace(share)) => tempdb::need(share, needed),
    };
    if matches!(had, StatementShare::QueryMemory { .. }) {
        words.extend(found.finished_runs.as_ref().and_then(memory::earlier));
    }
    (words, needed)
}

struct Advice {
    action: Message,
    /// How to see that it helped. Only a plan that names its steps can show that.
    verify: Option<Message>,
}

/// What a person can do about the steps that the words name.
fn advice(had: &StatementShare, need: &ResourceNeed) -> Vec<Advice> {
    let mut advice = Vec::new();
    match had {
        StatementShare::QueryMemory { .. } => {
            if need.compresses_into.is_some() {
                advice.push(Advice { action: message!("view.statement_plans.action.columns"), verify: None });
            }
            if !need.in_memory.is_empty() {
                let verify = Some(message!("view.statement_plans.verify"));
                advice.push(Advice { action: message!("view.statement_plans.action"), verify });
            }
        }
        StatementShare::TemporarySpace(_) => {
            if !(need.in_memory.is_empty() && need.in_tempdb.is_empty() && need.fills.is_empty()) {
                let verify = Some(message!("view.statement_plans.space.verify"));
                advice.push(Advice { action: message!("view.statement_plans.space.action"), verify });
            }
        }
    }
    advice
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
        let mut given: Vec<Advice> = Vec::new();
        for statement in &self.statements {
            let had = &statement.named.had;
            let mut words = who(had);
            words.extend(self.without_plan(statement));
            if let Some((_, found)) = plans.iter().find(|(receipt, _)| statement.plan.as_ref() == Some(*receipt)) {
                let (about_the_plan, needed) = plan(found, had);
                words.extend(about_the_plan);
                for new in needed.iter().flat_map(|needed| advice(had, needed)) {
                    // Several statements can need the same.
                    if !given.iter().any(|earlier| earlier.action == new.action) {
                        given.push(new);
                    }
                }
            }
            incident.claim(DerivedClaimKind::Observed, Message::paragraph(words));
            if matches!(had, StatementShare::TemporarySpace(_)) {
                incident.add_limitation(message!("view.statement_plans.space.limit"));
            }
        }
        for Advice { action, verify } in given {
            incident.append_action_message(action);
            if let Some(verify) = verify {
                incident.append_verify_message(verify);
                incident.add_limitation(message!("view.statement_plans.limit"));
            }
        }
        incident
    }

    /// Without the rows, a saved incident still says who had how much.
    pub fn incident_history_words(&self) -> impl Iterator<Item = Message> {
        self.statements.iter().map(|statement| {
            Message::paragraph(who(&statement.named.had).into_iter().chain(self.without_plan(statement)).collect())
        })
    }
}

#[cfg(test)]
mod tests;
