//! A classified graph identifies the waiting victim and possible peers, never an exclusive culprit.
use culprit_check_kit::{
    incident_limit::IncidentLimit,
    shared_incident::{NameInHistory, SharedIncident},
    who,
};
use culprit_model::{
    AdvicePresentation, Engine, Result, derived_diagnosis::DerivedClaimKind, error_detail::DeliveryProblem,
    i18n::Message, locate_error, message, plan::deadlock::Deadlock,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::explanation::IncidentExplanation,
    diagnostic_revision::{IncidentRecovery, OldMoment, TroubleOf},
    recipes::SharedTrigger,
};

mod several;
use several::Kinds;

/// The server ended a deadlock. Others take part in each of them, so each one is a case of its own.
pub const INCIDENT: SharedIncident = SharedIncident {
    of: TroubleOf::Database,
    trigger: SharedTrigger::Deadlock,
    limit: IncidentLimit::Once("the server ended the work of one of them"),
    responsible: who::DEADLOCK,
    // The log says when it was, and not whether there will be another one. The report lists all of them.
    over: IncidentRecovery::Moment(OldMoment::ShownElsewhere(())),
    name: NameInHistory::Kind("deadlock"),
};

/// So many kinds of deadlocks in one report get a sentence of their own.
const MOST_NAMED_KINDS: usize = 5;
/// The sentence about one kind names so many of its deadlocks by their sessions. The list of who took part has more.
const MOST_NAMED_PAIRS: usize = 3;

/// What one report of the server says. It can have several deadlocks, if the server found them in one search.
pub fn retained(
    deadlocks: Vec<Deadlock>,
    owner: Engine,
    receipt: &DiagnosticEvidenceRef,
) -> Result<IncidentExplanation> {
    let kinds = Kinds::of(&deadlocks);
    let action = advice(kinds.examples(), owner)?;
    let participants = super::taking_part(kinds.in_order(), owner, receipt)?;
    let (victim_summary, said) = match deadlocks.as_slice() {
        [one] => (one.messages.headline.clone(), one.messages.explanation.clone().into_iter().collect()),
        _ => (Some(kinds.summary()), kinds.sentences().collect::<Vec<_>>()),
    };
    Ok(IncidentExplanation {
        victim_summary,
        claims: said.into_iter().map(|said| (DerivedClaimKind::Observed, said)).collect(),
        action,
        verify: Some(message!("check.deadlocks.verify.graph")),
        participants,
        ..Default::default()
    })
}

/// How often a deadlock happened in the day until then.
#[derive(Clone, Copy, Debug)]
pub struct CameBack {
    pub times: u32,
    /// So many of these are in the report that opened the incident.
    pub here: u32,
    /// How many kinds of deadlocks this report has. The numbers are of the one that came back most often.
    pub kinds: usize,
}

impl CameBack {
    /// `None` if this was the first time. Two can be chance, so that alone is no finding.
    pub fn sentence(self) -> Option<Message> {
        let Self { times, here, kinds } = self;
        let is_one = here == 1 && kinds == 1;
        (times > here).then(|| {
            if is_one {
                message!("check.deadlocks.incident.again", count = times)
            } else {
                message!("check.deadlocks.incident.several.again", count = times)
            }
        })
    }
}

fn advice<'d>(deadlocks: impl Iterator<Item = &'d Deadlock>, owner: Engine) -> Result<Option<Message>> {
    let mut actions = Vec::new();
    let target = AdvicePresentation::redacted_for(owner);
    let fixes = deadlocks.map(|deadlock| deadlock.present_fixes(target)).collect::<Result<Vec<_>>>()?;
    for (fix, sql) in fixes.into_iter().flatten() {
        let title = fix.messages.title.clone().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let detail = fix.messages.detail.clone().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let action = Message::sequence(vec![title, detail], ": ");
        let entry = match (&fix.sql, sql) {
            (Some(advice), Some(sql)) if !sql.trim().is_empty() => {
                let sql = advice.in_a_sentence(owner.dialect(), owner.grammar())?;
                message!("view.synthesis.action_sql", action = action, sql = sql)
            }
            _ => action,
        };
        if !actions.contains(&entry) {
            actions.push(entry);
        }
    }
    Ok((!actions.is_empty()).then(|| Message::sequence(actions, "\n\n")))
}
