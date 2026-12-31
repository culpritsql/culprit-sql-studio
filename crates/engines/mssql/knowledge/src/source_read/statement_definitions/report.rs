//! Who had the resource that ran short, or who ran for long, and what the plan of the statement says about it. A plan says
//! what the server expected, so no sentence here says that an estimate was wrong.
use super::{SelectedStatement, StatementDefinitionsAnswer};
use crate::{
    facts::MssqlFact, plan_cache::definitions::MssqlStatementPlan, plan_capture,
    query_store::statement_report::why_unavailable, request_policy::compare_plans,
    source_read::named_statement::StatementShare,
};
use culprit_model::{
    Result, SourceState,
    derived_diagnosis::DerivedClaimKind,
    i18n::{Message, MessageValue},
    locate_error, message,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_portable::plan::{KeepingStep, resource_need};
use culprit_protocol::{CollectionStop, DiagnosticEvidenceRef, derived_diagnosis::explanation::IncidentExplanation};

mod memory;
mod tempdb;
mod time;

/// The largest ones explain the most. More of them hide it.
const MOST_SHOWN_STEPS: usize = 3;

fn size(kibibytes: u64) -> MessageValue {
    MessageValue::Bytes(kibibytes as f64 * 1024.0)
}

fn who(had: &StatementShare) -> Vec<Message> {
    match had {
        StatementShare::QueryMemory { holding, waiting } => memory::who(holding, waiting),
        StatementShare::TemporarySpace(share) => vec![tempdb::who(share)],
        StatementShare::Time(ended) => vec![time::who(ended)],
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

struct Advice {
    action: Message,
    /// How to see that it helped. Only a plan that names its steps can show that.
    verify: Option<Message>,
    /// What the plan leaves open about these steps.
    limit: Option<Message>,
}

/// The words about a plan, and what a person can do about the steps that they name.
fn plan(found: &MssqlStatementPlan, had: &StatementShare) -> (Vec<Message>, Vec<Advice>) {
    let read = match &found.plan.payload {
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing } => {
            Err(message!("view.statement_plans.gone"))
        }
        DefinitionPayload::Unavailable { reason } => {
            Err(message!("view.statement_plans.unavailable", reason = why_unavailable(*reason)))
        }
        DefinitionPayload::Available { text, .. } => {
            about_the_steps(text, had).ok_or_else(|| message!("view.statement_plans.unreadable"))
        }
    };
    let (mut words, mut advice) = read.unwrap_or_else(|why| (vec![why], Vec::new()));
    let finished = found.finished_runs.as_ref();
    // The server drops its count of the runs together with the plan.
    let is_gone = matches!(found.plan.payload, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing });
    words.extend(match (had, &found.runs_missing) {
        (StatementShare::TemporarySpace(_), _) => Vec::new(),
        (_, Some(missing)) => missing.of_a_plan(),
        (StatementShare::QueryMemory { .. }, None) => finished.and_then(memory::earlier).into_iter().collect(),
        (StatementShare::Time(_), None) if is_gone && finished.is_none() => Vec::new(),
        (StatementShare::Time(ended), None) => vec![time::how_it_ended(ended, finished)],
    });
    advice.extend(without_a_plan(had));
    (words, advice)
}

/// What to do also if nobody knows the steps.
fn without_a_plan(had: &StatementShare) -> Option<Advice> {
    let action = matches!(had, StatementShare::Time(_)).then(compare_plans)?;
    Some(Advice { action, verify: None, limit: None })
}

/// `None` if nobody can read the plan.
fn about_the_steps(text: &str, had: &StatementShare) -> Option<(Vec<Message>, Vec<Advice>)> {
    Some(match had {
        StatementShare::QueryMemory { .. } => {
            let needed = resource_need(text)?;
            (memory::need(&needed), memory::advice(&needed))
        }
        StatementShare::TemporarySpace(share) => {
            let needed = resource_need(text)?;
            (tempdb::need(share, &needed), tempdb::advice(&needed).into_iter().collect())
        }
        StatementShare::Time(_) => {
            let plan = plan_capture::parse(text).ok()?;
            let work = time::expected_work(plan.portable());
            (work.iter().cloned().collect(), work.map(|_| time::advice()).into_iter().collect())
        }
    })
}

/// The rows of the steps that a person looks at.
fn rows_are_expected() -> Message {
    message!("view.statement_plans.limit")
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
            let found = plans.iter().find(|(receipt, _)| statement.plan.as_ref() == Some(*receipt));
            let (about_the_plan, advice) = match found {
                Some((_, found)) => plan(found, had),
                None => (Vec::new(), without_a_plan(had).into_iter().collect()),
            };
            words.extend(about_the_plan);
            for new in advice {
                // Several statements can need the same.
                if !given.iter().any(|earlier| earlier.action == new.action) {
                    given.push(new);
                }
            }
            incident.claim(DerivedClaimKind::Observed, Message::paragraph(words));
            match had {
                StatementShare::QueryMemory { .. } => {}
                StatementShare::TemporarySpace(_) => {
                    incident.add_limitation(message!("view.statement_plans.space.limit"));
                }
                StatementShare::Time(_) => incident.add_limitation(message!("view.statement_plans.time.limit")),
            }
        }
        for Advice { action, verify, limit } in given {
            incident.append_action_message(action);
            verify.into_iter().for_each(|verify| incident.append_verify_message(verify));
            limit.into_iter().for_each(|limit| incident.add_limitation(limit));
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
