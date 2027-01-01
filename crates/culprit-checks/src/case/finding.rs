//! What a finding says about who or what is responsible, in the same form as an incident. Its check decided that there is
//! a problem and how sure that is. Here it is only decided what the recorded work shows about the statement, the setting
//! or the query that the check names.
use super::{
    Case, DerivedParticipant, Role, Statement,
    held_up::{HeldUp, waited_for_locks},
    verdict,
};
use crate::work_share::{
    incident::{HourIncident, ShownBy},
    room::shorten_until,
};
use culprit_check_kit::{
    own_conditions::MeantStatement,
    statement_work::{is_own_work, mostly_waited},
};
use culprit_model::{
    Counter, NativeQueryIdentity, Result, UtcInstant,
    derived_diagnosis::{DerivedClaimKind, DerivedPartKind},
    error_detail::DeliveryProblem,
    finding::{Confidence, Finding, FindingFacts, FindingStatement, QueryPart, SubjectKind},
    i18n::MessageValue,
    locate_error, message,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    serialization::json_size,
    workload::{
        family::{FamilyBasis, StatementFamily},
        heavy::HeavyStatement,
        share::{CallPattern, StorageUse, WorkMeasure},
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
    own_histories::ChangedMostRows,
};

/// What a case has for the queries and hours of its statement. Its text and the rows that show both need the rest.
const MAX_STATEMENT_BYTES: usize = MAX_PARTICIPANT_BYTES - MAX_DERIVED_SQL_BYTES - 8 * 1024;

/// Whether the statement can be saved with its text.
pub fn has_room_for(recorded: &FindingStatement) -> bool {
    json_size(&recorded.statement, MAX_STATEMENT_BYTES).is_ok()
}

/// The rows that show what a finding says.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RowsOfFinding {
    /// The text of the statement that it's about.
    pub text: Option<DefinedQuery>,
    /// The row that says most about that statement, or about the setting that the finding is about.
    pub measured: Option<DiagnosticEvidenceRef>,
    /// The statements that needed the most of the storage, if it's about that.
    pub used_storage: Vec<StorageUser>,
}

impl RowsOfFinding {
    pub fn of_one(text: Option<DefinedQuery>, measured: Option<DiagnosticEvidenceRef>) -> Self {
        Self { text, measured, used_storage: Vec::new() }
    }
}

/// A statement with the row that says how much of the storage it needed.
#[derive(Clone, Debug, PartialEq)]
pub struct StorageUser {
    pub text: DefinedQuery,
    pub measured: DiagnosticEvidenceRef,
    pub used: StorageUse,
    /// The time in which it used so much.
    pub when: DerivedWhen,
}

/// `looked_at` is the time from which the check had its evidence, and `rule` is what the check declared. `seen` has the
/// waits that polls saw in the time of the finding, each with the recorded query that every participant was running.
pub fn of_finding<Facts>(
    finding: &Finding<Facts>,
    facts: &FindingFacts,
    rows: RowsOfFinding,
    looked_at: &DerivedWhen,
    rule: Responsibility,
    seen: &[SeenWait],
) -> Result<DerivedCase> {
    let RowsOfFinding { text, measured, used_storage } = rows;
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
            let waited = facts.lock_wait.is_some().then_some(QueryPart::HadTheTrouble);
            if waited.is_none() && measured.is_some() {
                shares.extend(facts.query_share.as_deref().cloned());
            }
            case.add(found_query(text, measured.clone(), waited.or(facts.query_part), looked_at)?)?;
        }
        // The trouble is with something else, and this statement had it.
        (None, Some(text)) => {
            case.add(found_query(text, None, Some(QueryPart::HadTheTrouble), looked_at)?)?;
        }
        (None, None) => {}
    }
    for user in used_storage {
        case.add(storage_user(user)?)?;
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
    let failed = HourIncident::of(opened).shown_by == ShownBy::FailedRuns;
    let had_the_trouble = failed || !did_the_work(&recorded);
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

/// Whether it did the work that it is named for.
fn did_the_work(recorded: &FindingStatement) -> bool {
    let work = recorded.statement.work();
    let waited =
        work.elapsed_ms.zip(work.totals.waits).is_some_and(|(elapsed, waits)| mostly_waited(elapsed, waits.known_ms));
    // Without a main share its check looked at its run time.
    (recorded.shares.is_empty() && is_own_work(WorkMeasure::Elapsed, waited))
        || recorded.shares.iter().any(|share| is_own_work(share.measure, waited))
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
    let has_its_text = text.as_ref().is_some_and(|text| text.reference == measured);
    let mut evidence = vec![measured];
    let sql = add_definition(text, &mut evidence);
    let recorded = Box::new(family.clone());
    let history = DerivedHistoryMatch::Recorded { family: recorded, evidence: evidence.clone(), has_its_text };
    let statement = DerivedStatement { history: Some(history), ..DerivedStatement::new(sql) };
    let part = if had_the_trouble { QueryPart::HadTheTrouble } else { QueryPart::DidTheWork { basis: family.basis } };
    taking_part(DerivedStatementIdentity::Recorded(family.id.clone()), statement, Some(part), when, evidence)
}

/// One statement with the part that it had. `part` is `None` if its check found something else in it than how much it did.
fn taking_part(
    identity: DerivedStatementIdentity,
    statement: DerivedStatement,
    part: Option<QueryPart>,
    when: DerivedWhen,
    evidence: Vec<DiagnosticEvidenceRef>,
) -> Result<DerivedParticipant> {
    let statement = DerivedStatement { identity: Some(identity.clone()), ..statement };
    let supported = |statement, why| supported_at(&when, statement, why);
    let proven = |statement, proof| -> Result<_> {
        let relations = vec![DerivedRelation::at(when.clone())];
        let statement = ResponsibleStatement::new(identity, statement, relations, proof, evidence.clone())?;
        Ok((Role::Contributor, Statement::Responsible { statement }))
    };
    let (role, known) = match part {
        Some(QueryPart::HadTheTrouble) => (Role::Affected, Statement::Suffered { statement }),
        Some(QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition }) => {
            proven(statement, DerivedStatementProof::MeasuredWork)?
        }
        Some(QueryPart::AskedForIt) => proven(statement, DerivedStatementProof::AskedForIt)?,
        Some(QueryPart::DidTheWork { basis: FamilyBasis::QueryHashOnly }) => {
            (Role::Contributor, supported(statement, DerivedStatementSupport::MeasuredWork))
        }
        None => (Role::Contributor, supported(statement, DerivedStatementSupport::FoundByCheck)),
    };
    let mut participant = DerivedParticipant::new(None, when, [role]);
    participant.statements.push(known);
    participant.evidence = evidence;
    Ok(participant)
}

fn supported_at(when: &DerivedWhen, statement: DerivedStatement, why: DerivedStatementSupport) -> Statement {
    let relations = vec![DerivedRelation::at(when.clone())];
    Statement::Supported { statement, support: vec![DerivedReason { why, relations }] }
}

/// It needed much of the storage. Nothing shows that it's the reason why the storage was slow.
fn storage_user(user: StorageUser) -> Result<DerivedParticipant> {
    let StorageUser { text, measured, used, when } = user;
    let mut evidence = vec![measured];
    let identity = known_as(&text);
    let sql = add_definition(Some(text), &mut evidence);
    let statement = DerivedStatement { identity: Some(identity), ..DerivedStatement::new(sql) };
    let supported = supported_at(&when, statement, DerivedStatementSupport::UsedStorage { used });
    let mut participant = DerivedParticipant::new(None, when, [Role::Contributor]);
    participant.statements.push(supported);
    participant.evidence = evidence;
    Ok(participant)
}

/// The statement that changed the most rows around an incident that comes from changed rows. It may be responsible, and
/// what was counted says how much it had to do with it. `sql` is its text, if the later of the two reads shows it.
pub fn of_changed_rows(most: &ChangedMostRows<'_>, sql: DefinitionPayload) -> Result<IncidentExplanation> {
    let [from, until] = [most.during.start(), most.during.end()].map(UtcInstant::from_datetime);
    let when = DerivedWhen::measured(from?.as_str(), until?.as_str())
        .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
    let (rows, of_all) = (Counter::new(most.rows), Counter::new(most.of_all));
    let why = DerivedStatementSupport::ChangedMostRows { rows, of_all };
    let identity = Some(DerivedStatementIdentity::StatementCounters(most.statement.clone()));
    let statement = DerivedStatement { identity, ..DerivedStatement::new(sql) };
    let known = supported_at(&when, statement, why);
    let mut participant = DerivedParticipant::new(None, when, [Role::Contributor]);
    participant.statements.push(known);
    participant.evidence = vec![most.before.clone(), most.after.clone()];
    let mut case = Case::default();
    case.add(participant)?;
    Ok(IncidentExplanation { participants: case.participants, ..IncidentExplanation::default() })
}

/// From the first interval that its source recorded to the last one.
fn recorded_time(family: &StatementFamily) -> Option<DerivedWhen> {
    let intervals = || family.members.iter().flat_map(|member| &member.periods).map(|period| &period.interval);
    let from = intervals().map(|interval| &interval.from).min()?;
    let until = intervals().map(|interval| &interval.until).max()?;
    DerivedWhen::measured(from, until)
}

const NOT_COLLECTED: DefinitionPayload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };

/// The one query that a check names. Without the row that measured it, nothing proves its part.
fn found_query(
    text: DefinedQuery,
    measured: Option<DiagnosticEvidenceRef>,
    part: Option<QueryPart>,
    looked_at: &DerivedWhen,
) -> Result<DerivedParticipant> {
    let part = part.filter(|part| measured.is_some() || *part == QueryPart::HadTheTrouble);
    let mut evidence: Vec<_> = measured.into_iter().collect();
    let identity = known_as(&text);
    let sql = add_definition(Some(text), &mut evidence);
    taking_part(identity, DerivedStatement::new(sql), part, looked_at.clone(), evidence)
}

/// The statement that a server's own record names. `measured` is the row of that record, and `defined` the one with the
/// text. The engine says which part the statement had.
pub fn of_a_record(
    named: MeantStatement,
    measured: DiagnosticEvidenceRef,
    defined: Option<DiagnosticEvidenceRef>,
    client: Option<ActivityClient>,
    when: DerivedWhen,
) -> Result<DerivedParticipant> {
    let MeantStatement { identity, part, text } = named;
    let sql = text.map_or(NOT_COLLECTED, |(_, sql)| sql);
    let evidence = std::iter::once(measured.clone()).chain(defined.filter(|row| *row != measured)).collect();
    let known_as = DerivedStatementIdentity::StatementCounters(identity);
    let mut participant = taking_part(known_as, DerivedStatement::new(sql), Some(part), when, evidence)?;
    participant.client = client.map(|client| client.shown());
    Ok(participant)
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
        return NOT_COLLECTED;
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
