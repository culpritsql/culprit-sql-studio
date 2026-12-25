//! What a finding says about who or what is responsible, in the same form as an incident. Its check decided that there is
//! a problem and how sure that is. Here it is only decided what the recorded work shows about the statement, the setting
//! or the query that the check names.
use super::{Case, DerivedParticipant, Role, Statement, verdict};
use culprit_model::{
    NativeQueryIdentity, Result, WaitClass,
    derived_diagnosis::{DerivedClaimKind, DerivedPartKind},
    finding::{Confidence, Finding, FindingFacts, FindingStatement, SubjectKind},
    i18n::MessageValue,
    message,
    plan::{DefinitionPayload, PayloadUnavailable},
    serialization::json_size,
    workload::{
        family::{FamilyBasis, RecordedWork},
        share::{CallPattern, WorkMeasure},
    },
};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity,
    derived_diagnosis::{
        CaseVerdict, DefinedQuery, DerivedCase, DerivedClaim, DerivedConfidence, DerivedImpact, MAX_DERIVED_SQL_BYTES,
        participants::{
            DerivedHistoryMatch, DerivedPartProof, DerivedStatement, DerivedStatementIdentity, DerivedStatementProof,
            DerivedStatementSupport, MAX_PARTICIPANT_BYTES, ResponsiblePart, ResponsibleStatement,
        },
    },
};

/// If waiting took more than this part of its time, a long time isn't its own work.
const MOSTLY_WAITED: f64 = 0.5;

/// What a case has for the queries and hours of its statement. Its text and the rows that show both need the rest.
const MAX_STATEMENT_BYTES: usize = MAX_PARTICIPANT_BYTES - MAX_DERIVED_SQL_BYTES - 8 * 1024;

/// Whether the statement can be saved with its text.
pub fn has_room_for(facts: &FindingFacts) -> bool {
    let recorded = facts.recorded_statement.as_deref();
    recorded.is_none_or(|recorded| json_size(&recorded.statement, MAX_STATEMENT_BYTES).is_ok())
}

/// `text` is the statement's own, and `measured` is the row that says most about it.
pub fn of_finding<Facts>(
    finding: &Finding<Facts>,
    facts: &FindingFacts,
    text: Option<DefinedQuery>,
    measured: Option<DiagnosticEvidenceRef>,
) -> Result<DerivedCase> {
    let mut case = Case::default();
    let mut claims = Vec::new();
    let mut shares = Vec::new();
    match (&facts.recorded_statement, text) {
        (Some(recorded), text) => {
            shares.clone_from(&recorded.shares);
            claims.extend(recorded.call_pattern.as_ref().map(repeated_work));
            if let Some(measured) = measured {
                let waited = facts.lock_wait.is_some() || !did_the_work(recorded);
                case.add(measured_statement(recorded, waited, text, measured)?)?;
            }
        }
        (None, Some(text)) if finding.subject.kind == SubjectKind::Query => {
            case.add(found_by_check(text, measured, facts.lock_wait.is_some()))?;
        }
        (None, _) if finding.subject.kind == SubjectKind::Setting && finding.confidence == Confidence::High => {
            // Only the row of the setting itself shows its value.
            if let Some(read) = measured.filter(|row| matches!(row.native_key, NativeRecordIdentity::Setting { .. })) {
                let (kind, proof) = (DerivedPartKind::Setting, DerivedPartProof::FoundByCheck);
                case.blame(ResponsiblePart::new(kind, &finding.subject.name, proof, vec![read])?)?;
            }
        }
        (None, _) => {}
    }
    let judged = case.judge();
    let known = !judged.participants.is_empty();
    let reasons = if known { judged.verdict.confidence.reasons } else { Vec::new() };
    let verdict = CaseVerdict {
        status: judged.verdict.status,
        // The title says it.
        headline: None,
        confidence: DerivedConfidence { level: finding.confidence, reasons },
        impact: DerivedImpact { score: verdict::within_scale(finding.impact.score), waiting: None, shares },
    };
    Ok(DerivedCase::new(verdict, claims, judged.participants))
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
            | WorkMeasure::PhysicalReads => true,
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

/// The statement with every query that its source recorded for it. If it mostly waited, somebody else held it up, and a
/// measurement of the statement can't say who.
fn measured_statement(
    recorded: &FindingStatement,
    waited: bool,
    text: Option<DefinedQuery>,
    measured: DiagnosticEvidenceRef,
) -> Result<DerivedParticipant> {
    let family = &recorded.statement;
    let mut evidence = vec![measured];
    let sql = add_definition(text, &mut evidence);
    let identity = DerivedStatementIdentity::Recorded(family.id.clone());
    let history = DerivedHistoryMatch::Recorded { family: Box::new(family.clone()), evidence: evidence.clone() };
    let statement =
        DerivedStatement { identity: Some(identity.clone()), history: Some(history), ..DerivedStatement::new(sql) };
    let (role, known) = if waited {
        (Role::Affected, Statement::Suffered { statement })
    } else {
        let known = match family.basis {
            FamilyBasis::VerifiedDefinition => Statement::Responsible {
                statement: ResponsibleStatement::new(
                    identity,
                    statement,
                    DerivedStatementProof::MeasuredWork,
                    evidence.clone(),
                )?,
            },
            FamilyBasis::QueryHashOnly => {
                Statement::Supported { statement, support: vec![DerivedStatementSupport::MeasuredWork] }
            }
        };
        (Role::Contributor, known)
    };
    let mut participant = DerivedParticipant::new(None, [role]);
    participant.statements.push(known);
    participant.evidence = evidence;
    Ok(participant)
}

/// The query that a check names, for a source that doesn't tell which of its queries are one statement.
fn found_by_check(text: DefinedQuery, measured: Option<DiagnosticEvidenceRef>, waited: bool) -> DerivedParticipant {
    let mut evidence: Vec<_> = measured.into_iter().collect();
    let identity = known_as(&text);
    let sql = add_definition(Some(text), &mut evidence);
    let statement = DerivedStatement { identity: Some(identity), ..DerivedStatement::new(sql) };
    let (role, known) = if waited {
        (Role::Affected, Statement::Suffered { statement })
    } else {
        let support = vec![DerivedStatementSupport::FoundByCheck];
        (Role::Contributor, Statement::Supported { statement, support })
    };
    let mut participant = DerivedParticipant::new(None, [role]);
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
