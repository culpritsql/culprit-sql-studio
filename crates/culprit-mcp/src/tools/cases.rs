//! What a case says, for an incident and for a finding alike: who or what is responsible, with its SQL, its queries and
//! plans, how sure that is and why. It selects bounded saved fields and decides nothing.

use culprit_checks::{blocking::code_note, case::words};
use culprit_model::{
    ClientName, NativePlanIdentity, NativeQueryIdentity,
    derived_diagnosis::{DerivedAttributionStatus, DerivedClaimKind, DerivedLockBasis, DerivedPlanLink, DerivedUnseen},
    finding::Confidence,
    i18n::Message,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::{
        DerivedCase, DerivedClaim, DerivedConfidence, DerivedImpact,
        participants::{
            DerivedActor, DerivedHistoryMatch, DerivedNarrowing, DerivedParticipant, DerivedParticipantStatement,
            DerivedReason, DerivedRelation, DerivedRolesAt, DerivedSharedWait, DerivedSighting, DerivedStatement,
            DerivedStatementIdentity, DerivedStatementProof, DerivedUnprovenAt, DerivedWaitEdge, ResponsiblePart,
        },
    },
};
use serde::Serialize;

const PARTICIPANT_LIMIT: usize = 12;
const STATEMENT_LIMIT: usize = 5;
pub(super) const CONTEXT_LIMIT: usize = 16;
const TEXT_CHARS: usize = 1024;

#[derive(Serialize)]
pub(crate) struct Case<'a> {
    headline: Option<String>,
    attribution_status: DerivedAttributionStatus,
    confidence: ShownConfidence,
    impact: Said<&'a DerivedImpact>,
    claims: Vec<ShownClaim>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    machines: Vec<String>,
    participants: Cut<Participant<'a>>,
    edges: Cut<Said<&'a DerivedWaitEdge>>,
    shared_waits: Cut<Said<&'a DerivedSharedWait>>,
    parts: Cut<Said<&'a ResponsiblePart>>,
    not_saved: NotSaved,
    text_truncated: bool,
}
impl<'a> Case<'a> {
    pub fn new(row: &'a DerivedCase) -> Self {
        // Each participant already names the rows that show it.
        let DerivedCase {
            headline,
            status,
            confidence,
            impact,
            claims,
            machines,
            participants: case,
            kept_captures: _,
        } = row;
        let claimed = claims.iter().map(|claim| &claim.text);
        let machines = || machines.iter().flat_map(|machines| &machines.said);
        let texts = headline.iter().chain(&confidence.reasons).chain(claimed).chain(machines());
        Self {
            headline: headline.as_deref().map(preview),
            attribution_status: *status,
            confidence: ShownConfidence::new(confidence),
            impact: Said::new(impact, &words::impact(impact)),
            text_truncated: texts.into_iter().any(|text| truncated(text)),
            claims: claims.iter().map(ShownClaim::new).collect(),
            machines: machines().map(|said| preview(said)).collect(),
            // The most important ones come first, and a cut leaves out the end.
            participants: Cut::new(&case.entries, PARTICIPANT_LIMIT, Participant::new),
            edges: Cut::new(&case.edges, CONTEXT_LIMIT, |edge| Said::new(edge, &words::wait(edge, case))),
            shared_waits: Cut::new(&case.shared_waits, CONTEXT_LIMIT, |wait| {
                Said::new(wait, &[words::shared_wait(wait)])
            }),
            parts: Cut::new(&case.parts, CONTEXT_LIMIT, |part| Said::new(part, &words::responsible_part(part, case))),
            not_saved: NotSaved {
                participants: case.omitted_entries,
                edges: case.omitted_edges,
                shared_waits: case.omitted_shared_waits,
                more_looks: case.omits_looks,
                ends_of_texts: case.shortens_texts,
            },
        }
    }
    /// `texts` are shown in the same object as the case, so one flag says for all of them whether one is cut.
    pub fn beside(mut self, texts: &[&str]) -> Self {
        self.text_truncated |= texts.iter().any(|text| truncated(text));
        self
    }
    pub fn complete(&self) -> bool {
        !self.text_truncated
            && self.impact.complete()
            && self.participants.complete(Participant::complete)
            && self.edges.complete(Said::complete)
            && self.shared_waits.complete(Said::complete)
            && self.parts.complete(Said::complete)
    }
    pub fn trim(&mut self) -> bool {
        self.shared_waits.trim()
            || (self.edges.items.len() >= self.participants.items.len() && self.edges.trim())
            || self.participants.trim()
            || self.parts.trim()
    }
}
#[derive(Serialize)]
struct ShownConfidence {
    level: Confidence,
    reasons: Vec<String>,
}
impl ShownConfidence {
    fn new(known: &DerivedConfidence) -> Self {
        Self { level: known.level, reasons: known.reasons.iter().map(|reason| preview(reason)).collect() }
    }
}
#[derive(Serialize)]
struct ShownClaim {
    kind: DerivedClaimKind,
    text: String,
}
impl ShownClaim {
    fn new(claim: &DerivedClaim) -> Self {
        Self { kind: claim.kind, text: preview(&claim.text) }
    }
}
/// What the case had, and what was too much for the saved record.
#[derive(Serialize)]
struct NotSaved {
    participants: u32,
    edges: u32,
    shared_waits: u32,
    /// The first and the last look at whatever was seen of somebody are here.
    more_looks: bool,
    /// Some texts were too long, and here is their beginning. The linked rows have more of them.
    ends_of_texts: bool,
}
/// The start of a list, and how much of it is left out.
#[derive(Serialize)]
pub(super) struct Cut<T> {
    items: Vec<T>,
    available: usize,
    omitted: usize,
}
impl<T> Cut<T> {
    pub fn len(&self) -> usize {
        self.items.len()
    }
    fn of(mut items: Vec<T>, most: usize) -> Self {
        let available = items.len();
        items.truncate(most);
        Self { available, omitted: available - items.len(), items }
    }
    pub fn new<'a, Row>(rows: &'a [Row], most: usize, show: impl FnMut(&'a Row) -> T) -> Self {
        let items: Vec<T> = rows.iter().take(most).map(show).collect();
        Self { available: rows.len(), omitted: rows.len() - items.len(), items }
    }
    pub fn trim(&mut self) -> bool {
        let removed = self.items.pop().is_some();
        self.omitted = self.available - self.items.len();
        removed
    }
    pub fn complete(&self, item: impl Fn(&T) -> bool) -> bool {
        self.omitted == 0 && self.items.iter().all(item)
    }
}
/// A part of the case with the sentences that say what it means.
#[derive(Serialize)]
struct Said<T> {
    #[serde(flatten)]
    row: T,
    meaning: Vec<String>,
    text_truncated: bool,
}
impl<T> Said<T> {
    fn new(row: T, messages: &[Message]) -> Self {
        let texts: Vec<String> = messages.iter().map(Message::render).collect();
        Self {
            row,
            meaning: texts.iter().map(|text| preview(text)).collect(),
            text_truncated: texts.iter().any(|text| truncated(text)),
        }
    }
    fn complete(&self) -> bool {
        !self.text_truncated
    }
}
#[derive(Serialize)]
struct Participant<'a> {
    id: &'a str,
    name: String,
    actor: &'a Option<DerivedActor>,
    /// What it did at each time. A part that it had at one time says nothing about another.
    roles: &'a [DerivedRolesAt],
    part_in_case: Vec<String>,
    client: &'a Option<ActivityClient>,
    client_library: &'a Option<ClientName>,
    client_process_id: &'a Option<String>,
    sightings: Cut<&'a DerivedSighting>,
    unseen: Option<&'a DerivedUnseen>,
    statements: Cut<Said<Statement<'a>>>,
    /// Statements of which one is responsible, and nothing says which.
    narrowed: Cut<Said<Narrowed<'a>>>,
    unproven: Vec<Said<&'a DerivedUnprovenAt>>,
    /// Without the rows that the sightings name already.
    evidence: Cut<&'a DiagnosticEvidenceRef>,
}
impl<'a> Participant<'a> {
    fn new(row: &'a DerivedParticipant) -> Self {
        let mut evidence: Vec<&DiagnosticEvidenceRef> = Vec::new();
        for receipt in row.receipts() {
            if !evidence.contains(&receipt) && !row.sightings.iter().any(|seen| seen.evidence == *receipt) {
                evidence.push(receipt);
            }
        }
        Self {
            id: row.id(),
            name: preview(&words::who(row).render()),
            actor: &row.actor,
            roles: &row.roles,
            part_in_case: words::part_in_case(row).iter().map(Message::render).collect(),
            client: &row.client,
            client_library: &row.client_library,
            client_process_id: &row.client_process_id,
            sightings: Cut::new(&row.sightings, STATEMENT_LIMIT, |seen| seen),
            unseen: row.unseen.as_ref(),
            statements: Cut::new(&row.statements, STATEMENT_LIMIT, |known| {
                Said::new(Statement::of_participant(known), &words::statement(known, row))
            }),
            narrowed: Cut::new(&row.narrowed, STATEMENT_LIMIT, |narrowing| {
                Said::new(Narrowed::new(narrowing), &words::narrowing(narrowing))
            }),
            unproven: row.unproven.iter().zip(words::gaps(row)).map(|(gap, said)| Said::new(gap, &said)).collect(),
            evidence: Cut::new(&evidence, CONTEXT_LIMIT, |receipt| *receipt),
        }
    }
    fn complete(&self) -> bool {
        self.sightings.omitted == 0
            && self.evidence.omitted == 0
            && self.statements.complete(|known| known.complete() && known.row.complete())
            && self.narrowed.complete(|few| few.complete() && few.row.statements.complete(Statement::complete))
            && self.unproven.iter().all(Said::complete)
    }
}
#[derive(Serialize)]
struct Narrowed<'a> {
    object: &'a str,
    checked: u32,
    shown_by: Option<DerivedLockBasis>,
    relations: &'a [DerivedRelation],
    statements: Cut<Statement<'a>>,
}
impl<'a> Narrowed<'a> {
    fn new(row: &'a DerivedNarrowing) -> Self {
        Self {
            object: &row.object,
            checked: row.checked,
            shown_by: row.shown_by,
            relations: &row.relations,
            statements: Cut::new(&row.statements, CONTEXT_LIMIT, |statement| Statement::new("possible", statement)),
        }
    }
}
#[derive(Serialize)]
struct Statement<'a> {
    kind: &'static str,
    support: &'a [DerivedReason],
    proof: Option<&'a DerivedStatementProof>,
    /// What the proof was seen with. It counts for nothing else.
    proven_for: &'a [DerivedRelation],
    /// The rings in which it waited, such as a deadlock. Nobody in one is the only one to blame.
    in_rings: &'a [DerivedRelation],
    /// When others stood in line behind it. It waited itself, so it isn't the one to blame.
    in_lines: &'a [DerivedRelation],
    identity: &'a Option<DerivedStatementIdentity>,
    query_hash: &'a Option<String>,
    object: &'a Option<String>,
    observed_at: &'a Option<String>,
    /// It is never the text of a whole batch.
    sql: Sql<'a>,
    code: Option<Code<'a>>,
    query_history: Option<Said<InHistory<'a>>>,
}
impl<'a> Statement<'a> {
    fn of_participant(row: &'a DerivedParticipantStatement) -> Self {
        let statement = |kind| Self::new(kind, row.statement());
        match row {
            DerivedParticipantStatement::Suffered { .. } => statement("suffered"),
            DerivedParticipantStatement::Current { .. } => statement("current"),
            DerivedParticipantStatement::Previous { .. } => statement("previous"),
            DerivedParticipantStatement::InRing { relations, .. } => {
                Self { in_rings: relations, ..statement("in-ring") }
            }
            DerivedParticipantStatement::InLine { relations, .. } => {
                Self { in_lines: relations, ..statement("in-line") }
            }
            DerivedParticipantStatement::Supported { support, .. } => Self { support, ..statement("supported") },
            DerivedParticipantStatement::Disputed { statement: known, .. } => {
                Self { proof: Some(known.proof()), proven_for: known.relations(), ..statement("disputed") }
            }
            DerivedParticipantStatement::Responsible { statement: known } => {
                Self { proof: Some(known.proof()), proven_for: known.relations(), ..statement("responsible") }
            }
        }
    }
    fn new(kind: &'static str, row: &'a DerivedStatement) -> Self {
        Self {
            kind,
            support: &[],
            proof: None,
            proven_for: &[],
            in_rings: &[],
            in_lines: &[],
            identity: &row.identity,
            query_hash: &row.query_hash,
            object: &row.object,
            observed_at: &row.observed_at,
            sql: Sql::new(&row.sql),
            code: row
                .code
                .as_ref()
                .map(|code| Code { label: preview(&code_note(code).render()), batch: code.batch().map(Sql::new) }),
            query_history: row
                .history
                .as_ref()
                .map(|found| Said::new(InHistory::new(found), &words::in_history(found))),
        }
    }
    fn complete(&self) -> bool {
        self.sql.complete()
            && self.code.as_ref().and_then(|code| code.batch.as_ref()).is_none_or(Sql::complete)
            && self
                .query_history
                .as_ref()
                .is_none_or(|found| found.complete() && found.row.queries.omitted == 0 && found.row.plans.omitted == 0)
    }
}
#[derive(Serialize)]
struct Code<'a> {
    label: String,
    batch: Option<Sql<'a>>,
}
#[derive(Serialize)]
struct InHistory<'a> {
    #[serde(rename = "match")]
    found: &'static str,
    queries: Cut<&'a NativeQueryIdentity>,
    plans: Cut<HistoryPlan<'a>>,
}
#[derive(Serialize)]
struct HistoryPlan<'a> {
    identity: &'a NativePlanIdentity,
    plan_hash: Option<&'a str>,
    link: DerivedPlanLink,
}
impl<'a> InHistory<'a> {
    fn new(row: &'a DerivedHistoryMatch) -> Self {
        let mut shown_plans = Vec::new();
        let mut unlisted = 0;
        let (found, queries): (_, Vec<&NativeQueryIdentity>) = match row {
            DerivedHistoryMatch::NoMatch { .. } => ("no-match", Vec::new()),
            DerivedHistoryMatch::Ambiguous { queries, .. } => ("ambiguous", queries.iter().collect()),
            DerivedHistoryMatch::Family { queries, .. } => ("family", queries.iter().collect()),
            DerivedHistoryMatch::Exact { query, plans, .. } => {
                shown_plans.extend(plans.iter().map(|plan| HistoryPlan {
                    identity: &plan.identity,
                    plan_hash: plan.plan_hash.as_deref(),
                    link: plan.link,
                }));
                ("exact", vec![query])
            }
            DerivedHistoryMatch::Recorded { family, .. } => {
                let plans = family.members.iter().flat_map(|member| &member.plans);
                let link = DerivedPlanLink::Historical;
                shown_plans.extend(plans.map(|identity| HistoryPlan { identity, plan_hash: None, link }));
                unlisted = family.omitted.as_ref().map_or(0, |rest| rest.members as usize);
                ("recorded", family.members.iter().map(|member| &member.query).collect())
            }
        };
        let mut queries = Cut::new(&queries, CONTEXT_LIMIT, |query| *query);
        queries.available += unlisted;
        queries.omitted += unlisted;
        Self { found, queries, plans: Cut::of(shown_plans, CONTEXT_LIMIT) }
    }
}
#[derive(Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
enum Sql<'a> {
    Available { text: String, sha256: &'a str, redaction_version: u32, text_truncated: bool, is_cut: bool },
    Unavailable { reason: &'a PayloadUnavailable },
}
impl<'a> Sql<'a> {
    fn new(row: &'a DefinitionPayload) -> Self {
        match row {
            DefinitionPayload::Available { text, sha256, redaction_version, .. } => Self::Available {
                text: preview(text),
                sha256,
                redaction_version: *redaction_version,
                text_truncated: truncated(text),
                is_cut: row.is_cut(),
            },
            DefinitionPayload::Unavailable { reason } => Self::Unavailable { reason },
        }
    }
    fn complete(&self) -> bool {
        !matches!(self, Self::Available { text_truncated: true, .. })
    }
}
pub(super) fn preview(text: &str) -> String {
    culprit_model::format::excerpt(text, TEXT_CHARS).text
}
pub(super) fn truncated(text: &str) -> bool {
    culprit_model::format::excerpt(text, TEXT_CHARS).truncated
}
