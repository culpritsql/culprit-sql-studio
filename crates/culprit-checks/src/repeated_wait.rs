//! When many sessions wait for the same thing at once, each of them can wait for a few milliseconds only, and nobody
//! notices. If that comes back in several hours of a day, more load makes them queue for longer.
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, SavedHours, Scan, ScoreBasis, SharedCheck,
    Verdict, Wording, Words, evidence::requirements::Requirement, incident_limit::WaitLimit, severity_score,
    workload_finding::number,
};
use culprit_model::{
    Fix, Result, Severity, Unit,
    cause::CauseSubject,
    finding::{Actionability, Category, Confidence, FindingFacts, Subject, SubjectKind},
    key,
    outlook::Outlook,
    t,
    wait_resources::RepeatedWait,
};

/// Once can be chance, such as a job that started many sessions.
const LEAST_HOURS: u16 = 3;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::RepeatedWait,
        Category::Queries,
        culprit_check_kit::who::REPEATED_WAIT,
        &[Requirement::RepeatedWaits],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.repeated_wait.info.title"),
            description: culprit_model::t!("check.repeated_wait.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.needs_hours = Some(SavedHours::RepeatedWaits);
    declaration
});

pub struct RepeatedWaitDiagnosis;

impl Diagnosis for RepeatedWaitDiagnosis {
    type Case<'s> = &'s RepeatedWait;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        Ok(scan.repeated_waits().iter().filter(|wait| wait.hours >= LEAST_HOURS).map(decision).collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: DECLARATION.category,
            severity: SEVERITY,
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
        }
    }

    fn word(&self, _: &Wording<'_>, wait: &Self::Case<'_>) -> Words {
        words(wait)
    }
}

culprit_check_kit::diagnose!(RepeatedWaitDiagnosis);

const SEVERITY: Severity = Severity::Low;

/// Names the thing in the ID of a finding, and the rows of the capture that it rests on.
pub fn subject_key(thing: &CauseSubject) -> String {
    match thing {
        CauseSubject::Shared { resource } => resource.clone(),
        CauseSubject::Object { schema, name, part } => {
            [Some(schema), Some(name), part.as_ref()].into_iter().flatten().cloned().collect::<Vec<_>>().join(".")
        }
        other => format!("{other:?}"),
    }
}

fn decision(wait: &RepeatedWait) -> Decision<&RepeatedWait> {
    Decision {
        subject_key: subject_key(&wait.thing.subject),
        subject: Subject { kind: SubjectKind::Database, name: String::new() },
        evidence: Evidence {
            metrics: vec![
                number(key!("check.repeated_wait.metric.hours"), f64::from(wait.hours), Unit::Count),
                number(key!("check.repeated_wait.metric.most"), f64::from(wait.most_at_once), Unit::Count),
            ],
            impact: ImpactEvidence { score: ScoreBasis::Explicit(severity_score(SEVERITY)), ..Default::default() },
            ..Default::default()
        },
        facts: FindingFacts {
            outlook: Some(Outlook::SameThingAgain {
                thing: wait.thing.subject.clone(),
                of_the_server: wait.thing.of_the_server,
                hours: wait.hours,
                of: wait.of,
                at_once: wait.most_at_once,
            }),
            ..Default::default()
        },
        rate_basis: Default::default(),
        tense: Default::default(),
        case: wait,
    }
}

fn words(wait: &RepeatedWait) -> Words {
    let thing = wait.thing.name.message().render();
    let mut summary = vec![t!("check.repeated_wait.summary.most", most = wait.most_at_once)];
    if let Some((application, hours)) = &wait.mostly {
        summary.push(t!("check.repeated_wait.summary.application", application = application, hours = *hours));
    }
    summary.push(t!("check.repeated_wait.summary.outlook"));
    if wait.thing.of_the_server {
        summary.push(t!("check.repeated_wait.summary.server"));
    }
    summary.extend(wait.thing.about.as_ref().map(|about| about.message().render()));
    let fix = match (&wait.thing.advice, &wait.mostly) {
        (Some(advice), _) => advice.message().render(),
        (None, Some((application, _))) => t!("check.repeated_wait.fix.application", application = application),
        (None, None) => t!("check.repeated_wait.fix.sessions"),
    };
    Words {
        title: t!("check.repeated_wait.title", thing = thing, hours = wait.hours, of = wait.of),
        summary: summary.join(" "),
        impact_label: t!("check.repeated_wait.impact", most = wait.most_at_once),
        metric_labels: vec![t!("check.repeated_wait.metric.hours"), t!("check.repeated_wait.metric.most")],
        fix: Some(Fix { summary: fix, sql: None, cost: None }),
        verify: vec![t!(
            "check.repeated_wait.verify",
            hours = LEAST_HOURS,
            sessions = WaitLimit::WAIT.at_once.unwrap_or_default()
        )],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests;
