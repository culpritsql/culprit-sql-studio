//! What a finding says about who or what is responsible, in the same form as an incident. Its check decided that there is
//! a problem and how sure that is. Here it is only decided what the recorded work shows about the statement, the setting
//! or the query that the check names.
use super::{
    Case, DerivedParticipant, Role, Statement,
    held_up::{HeldUp, waited_for_locks},
    verdict,
};
use crate::work_share::room::shorten_until;
use culprit_model::{
    NativeQueryIdentity, Result, WaitClass,
    derived_diagnosis::{DerivedClaimKind, DerivedPartKind},
    finding::{Confidence, Finding, FindingFacts, FindingStatement, SubjectKind},
    i18n::MessageValue,
    message,
    plan::{DefinitionPayload, PayloadUnavailable},
    serialization::json_size,
    workload::{
        family::{FamilyBasis, RecordedWork, StatementFamily},
        heavy::HeavyStatement,
        share::{CallPattern, WorkMeasure},
    },
};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity,
    blocking::SeenWait,
    derived_diagnosis::{
        CaseVerdict, DefinedQuery, DerivedCase, DerivedClaim, DerivedConfidence, DerivedImpact, MAX_DERIVED_SQL_BYTES,
        explanation::IncidentExplanation,
        participants::{
            DerivedHistoryMatch, DerivedPartProof, DerivedReason, DerivedRelation, DerivedStatement,
            DerivedStatementIdentity, DerivedStatementProof, DerivedStatementSupport, DerivedWhen,
            MAX_PARTICIPANT_BYTES, ResponsiblePart, ResponsibleStatement,
        },
        responsibility::Responsibility,
    },
};

/// If waiting took more than this part of its time, a long time isn't its own work.
const MOSTLY_WAITED: f64 = 0.5;

/// What a case has for the queries and hours of its statement. Its text and the rows that show both need the rest.
const MAX_STATEMENT_BYTES: usize = MAX_PARTICIPANT_BYTES - MAX_DERIVED_SQL_BYTES - 8 * 1024;

/// Whether the statement can be saved with its text.
pub fn has_room_for(recorded: &FindingStatement) -> bool {
    json_size(&recorded.statement, MAX_STATEMENT_BYTES).is_ok()
}

/// `text` is the statement's own, and `measured` is the row that says most about it. `looked_at` is the time from
/// which the check had its evidence, and `rule` is what the check declared. `seen` has the waits that polls saw in the time
/// of the finding, each with the recorded query that every participant was running.
pub fn of_finding<Facts>(
    finding: &Finding<Facts>,
    facts: &FindingFacts,
    text: Option<DefinedQuery>,
    measured: Option<DiagnosticEvidenceRef>,
    looked_at: &DerivedWhen,
    rule: Responsibility,
    seen: &[SeenWait],
) -> Result<DerivedCase> {
    let mut case = Case::default();
    let mut claims = Vec::new();
    let (mut shares, mut over_day) = (Vec::new(), Vec::new());
    let subject = finding.subject.kind;
    let recorded = facts.recorded_statement.as_deref();
    let is_about_locks = facts.lock_wait.is_some() || recorded.is_some_and(waited_for_locks);
    let held_up = who_held_up(recorded, is_about_locks, text.as_ref(), seen);
    match (&facts.recorded_statement, text) {
        (Some(recorded), text) => {
            shares.clone_from(&recorded.shares);
            over_day.clone_from(&recorded.over_day);
            claims.extend(recorded.call_pattern.as_ref().map(repeated_work));
            if let Some(measured) = &measured {
                let waited = facts.lock_wait.is_some() || !did_the_work(recorded);
                case.add(measured_statement(recorded, waited, text, measured.clone(), looked_at)?)?;
            }
        }
        (None, Some(text)) if subject == SubjectKind::Query => {
            let had_it = facts.query_had_the_trouble || facts.lock_wait.is_some();
            case.add(found_by_check(text, measured.clone(), had_it, looked_at))?;
        }
        // The trouble is with something else, and this statement had it.
        (None, Some(text)) => {
            case.add(found_by_check(text, None, true, looked_at))?;
        }
        (None, None) => {}
    }
    // Only the row of the setting itself shows its value.
    let value = measured.filter(|row| matches!(row.native_key, NativeRecordIdentity::Setting { .. }));
    if subject == SubjectKind::Setting
        && finding.confidence == Confidence::High
        && let Some(value) = value
    {
        let (kind, proof) = (DerivedPartKind::Setting, DerivedPartProof::FoundByCheck);
        case.blame(ResponsiblePart::new(kind, &finding.subject.name, proof, vec![value])?)?;
    }
    let (case, who_held_it_up) = held_up.add_to(case, rule)?;
    claims.extend(who_held_it_up.map(|text| DerivedClaim { kind: DerivedClaimKind::Observed, text: text.into() }));
    let judged = case.judge(rule);
    let score = finding.impact.score;
    let score = recorded.map_or(score, |recorded| verdict::of_work(score, &recorded.statement));
    let verdict = CaseVerdict {
        status: judged.verdict.status,
        // The title says it.
        headline: None,
        confidence: DerivedConfidence { level: finding.confidence, reasons: judged.verdict.confidence.reasons },
        impact: DerivedImpact { score: verdict::within_scale(score), waiting: None, shares, over_day },
    };
    Ok(DerivedCase::new(verdict, claims, judged.participants))
}

/// Adds the statement whose work opened an incident. It gets the role and the proof that it has in the finding of its hour.
/// If runs of it failed, it had the trouble, and its own work doesn't show what ended them. `rule` is what the incident
/// declared.
pub fn of_recorded_work(
    mut said: IncidentExplanation,
    opened: &HeavyStatement,
    mut recorded: FindingStatement,
    text: Option<DefinedQuery>,
    measured: DiagnosticEvidenceRef,
    rule: Responsibility,
    seen: &[SeenWait],
) -> Result<IncidentExplanation> {
    shorten_until(&mut recorded, &has_room_for).into_iter().for_each(|sentence| said.add_limitation(sentence));
    let held_up = who_held_up(Some(&recorded), waited_for_locks(&recorded), text.as_ref(), seen);
    let mut case = Case::default();
    case.merge(std::mem::take(&mut said.participants))?;
    let had_the_trouble = opened.is_about_failures() || !did_the_work(&recorded);
    let looked_at = DerivedWhen::look(opened.hour.canonical());
    case.add(measured_statement(&recorded, had_the_trouble, text, measured, &looked_at)?)?;
    let (case, who_held_it_up) = held_up.add_to(case, rule)?;
    if let Some(sentence) = who_held_it_up {
        said.claim(DerivedClaimKind::Observed, sentence);
    }
    said.participants = case.participants;
    (said.shares, said.over_day) = (recorded.shares, recorded.over_day);
    Ok(said)
}

/// Who held up a statement in the waits that polls saw. Nobody, unless its waits for locks are what it's about.
fn who_held_up<'a>(
    recorded: Option<&FindingStatement>,
    is_about_locks: bool,
    text: Option<&DefinedQuery>,
    seen: &'a [SeenWait],
) -> HeldUp<'a> {
    if !is_about_locks {
        return HeldUp::default();
    }
    let members = recorded.iter().flat_map(|recorded| &recorded.statement.members).map(|member| &member.query);
    HeldUp::of(&members.chain(text.map(|text| &text.identity)).collect::<Vec<_>>(), seen)
}

/// Whether it did the work that it is named for. If it stands out only by the time in which it waited for others, somebody
/// else held it up.
fn did_the_work(recorded: &FindingStatement) -> bool {
    let waited = mostly_waited(&recorded.statement.work());
    // Without a main share its check looked at its run time.
    (recorded.shares.is_empty() && !waited)
        || recorded.shares.iter().any(|share| match share.measure {
            WorkMeasure::Elapsed => !waited,
            WorkMeasure::Wait { class } => !is_held_up(class),
            WorkMeasure::Cpu
            | WorkMeasure::Calls
            | WorkMeasure::Rows
            | WorkMeasure::LogicalReads
            | WorkMeasure::PhysicalReads
            | WorkMeasure::LogBytes
            | WorkMeasure::TemporaryBytes
            | WorkMeasure::Planning
            | WorkMeasure::Io => true,
        })
}

/// `false` also when nobody recorded its waits, because then nothing says that others held it up.
fn mostly_waited(work: &RecordedWork) -> bool {
    work.elapsed_ms.zip(work.totals.waits.as_ref()).is_some_and(|(elapsed, waits)| {
        let held_up = waits.known_ms.iter().filter(|(class, _)| is_held_up(**class));
        held_up.map(|(_, ms)| ms).sum::<f64>() > elapsed * MOSTLY_WAITED
    })
}

/// Somebody else had what it waited for. The other waits are for its own reads, its own log or its own workers.
fn is_held_up(class: WaitClass) -> bool {
    match class {
        WaitClass::Lock | WaitClass::Latch | WaitClass::Memory | WaitClass::Workers | WaitClass::Network => true,
        WaitClass::Cpu
        | WaitClass::Rpc
        | WaitClass::Storage
        | WaitClass::Io
        | WaitClass::Rows
        | WaitClass::Log
        | WaitClass::LogGovernance
        | WaitClass::Parallelism
        | WaitClass::Compilation
        | WaitClass::Other => false,
    }
}

/// The statement with every query that its source recorded for it. If it only had the trouble, because it mostly waited or
/// because its runs failed, a measurement of the statement can't say who or what is responsible.
fn measured_statement(
    recorded: &FindingStatement,
    had_the_trouble: bool,
    text: Option<DefinedQuery>,
    measured: DiagnosticEvidenceRef,
    looked_at: &DerivedWhen,
) -> Result<DerivedParticipant> {
    let family = &recorded.statement;
    let when = recorded_time(family).unwrap_or_else(|| looked_at.clone());
    let mut evidence = vec![measured];
    let sql = add_definition(text, &mut evidence);
    let identity = DerivedStatementIdentity::Recorded(family.id.clone());
    let history = DerivedHistoryMatch::Recorded { family: Box::new(family.clone()), evidence: evidence.clone() };
    let statement =
        DerivedStatement { identity: Some(identity.clone()), history: Some(history), ..DerivedStatement::new(sql) };
    let (role, known) = if had_the_trouble {
        (Role::Affected, Statement::Suffered { statement })
    } else {
        let known = match family.basis {
            FamilyBasis::VerifiedDefinition => Statement::Responsible {
                statement: ResponsibleStatement::new(
                    identity,
                    statement,
                    vec![DerivedRelation::at(when.clone())],
                    DerivedStatementProof::MeasuredWork,
                    evidence.clone(),
                )?,
            },
            FamilyBasis::QueryHashOnly => {
                Statement::Supported { statement, support: reason(DerivedStatementSupport::MeasuredWork, &when) }
            }
        };
        (Role::Contributor, known)
    };
    let mut participant = DerivedParticipant::new(None, when, [role]);
    participant.statements.push(known);
    participant.evidence = evidence;
    Ok(participant)
}

fn reason(why: DerivedStatementSupport, when: &DerivedWhen) -> Vec<DerivedReason> {
    vec![DerivedReason { why, relations: vec![DerivedRelation::at(when.clone())] }]
}

/// From the first interval that its source recorded to the last one.
fn recorded_time(family: &StatementFamily) -> Option<DerivedWhen> {
    let intervals = || family.members.iter().flat_map(|member| &member.periods).map(|period| &period.interval);
    let from = intervals().map(|interval| &interval.from).min()?;
    let until = intervals().map(|interval| &interval.until).max()?;
    DerivedWhen::measured(from, until)
}

/// The query that a check names, for a source that doesn't tell which of its queries are one statement.
fn found_by_check(
    text: DefinedQuery,
    measured: Option<DiagnosticEvidenceRef>,
    had_the_trouble: bool,
    looked_at: &DerivedWhen,
) -> DerivedParticipant {
    let mut evidence: Vec<_> = measured.into_iter().collect();
    let identity = known_as(&text);
    let sql = add_definition(Some(text), &mut evidence);
    let statement = DerivedStatement { identity: Some(identity), ..DerivedStatement::new(sql) };
    let (role, known) = if had_the_trouble {
        (Role::Affected, Statement::Suffered { statement })
    } else {
        let support = reason(DerivedStatementSupport::FoundByCheck, looked_at);
        (Role::Contributor, Statement::Supported { statement, support })
    };
    let mut participant = DerivedParticipant::new(None, looked_at.clone(), [role]);
    participant.statements.push(known);
    participant.evidence = evidence;
    participant
}

fn known_as(text: &DefinedQuery) -> DerivedStatementIdentity {
    let identity: NativeQueryIdentity = text.identity.clone();
    match text.reference.native_key {
        NativeRecordIdentity::QueryDefinition(_) => DerivedStatementIdentity::QueryHistory(identity),
        _ => DerivedStatementIdentity::StatementCounters(identity),
    }
}

/// The text goes with the row that defines it.
fn add_definition(text: Option<DefinedQuery>, evidence: &mut Vec<DiagnosticEvidenceRef>) -> DefinitionPayload {
    let Some(DefinedQuery { reference, sql, .. }) = text else {
        return DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    };
    if !evidence.contains(&reference) {
        evidence.push(reference);
    }
    sql
}

/// Equal counts are no proof, so it's told as what it is.
fn repeated_work(pattern: &CallPattern) -> DerivedClaim {
    let text = message!(
        "view.case.repeated_work",
        query = MessageValue::name(&pattern.query.query_id),
        hours = u32::from(pattern.hours),
        runs = MessageValue::Count(pattern.calls_per_hour)
    );
    DerivedClaim { kind: DerivedClaimKind::Hypothesis, text: text.into() }
}

#[cfg(test)]
mod tests;
