//! What a reader gets of a case, whether an incident or a finding tells it. Somebody who asks what is wrong doesn't have to
//! know the difference. It only puts together what is saved.
use super::{
    DerivedCase, DerivedFinding, DerivedIncident, RecordedFinding,
    participants::{
        DerivedActor, DerivedParticipant, DerivedParticipantStatement, DerivedStatement, DerivedStatementIdentity,
        DerivedWhen,
    },
};
use crate::diagnostic_revision::Moments;
use culprit_model::{
    NativePlanIdentity, NativeQueryIdentity, UtcInstant,
    derived_diagnosis::{AnsweredStatementKind, DerivedAttributionStatus, DerivedParticipantRole},
    finding::Confidence,
    format,
};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    cmp::{Ordering, Reverse},
};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model)]
pub enum DerivedAnswerKind {
    /// Somebody waited, or something failed, at a known moment.
    Incident,
    /// A check found it in what was measured or read over time.
    Finding,
}

/// The statement to look at first. Its text never stands without what it is in the case, because it can be the one that
/// had to wait.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct RankedStatement {
    pub kind: AnsweredStatementKind,
    /// The beginning of its text, without values. `None` if nobody could read it.
    pub sql: Option<String>,
}

/// One of those who waited for each other.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct ListedMember {
    pub actor: Option<DerivedActor>,
    /// The beginning of what it waited with, without values. `None` if nobody could read it.
    pub sql: Option<String>,
    /// The text is a whole batch, and nobody knows which of its statements waited.
    pub is_only_a_batch: bool,
    /// The server ended it so that the others could go on. That doesn't make it responsible.
    pub was_ended: bool,
}

/// Those who waited for each other. A list shows them together, because whoever stands there alone looks like the one to
/// blame.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct ListedRing {
    /// The first ones, each before the one that it waited for.
    pub first: Vec<ListedMember>,
    /// So many more took part.
    pub more: u32,
}

/// What a list shows of the SQL of a case.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "form", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub enum ListedStatements {
    First(RankedStatement),
    Ring(ListedRing),
}

/// One line of the list that a reader sees first. The whole answer is in the incident or the finding with this ID.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct RankedAnswer {
    pub kind: DerivedAnswerKind,
    pub case_id: String,
    /// The analysis that has the newest answer about the case.
    pub analysis_id: String,
    pub title: String,
    /// Who or what is responsible, or that it isn't known. `None` if the title says it.
    pub headline: Option<String>,
    pub statements: Option<ListedStatements>,
    pub status: DerivedAttributionStatus,
    pub confidence: Confidence,
    /// From 0 to 100. Incidents and findings are on the same scale.
    pub score: f64,
    pub action: Option<String>,
    /// It still goes on, as far as the newest answer knows.
    pub is_open: bool,
    /// When it happened, if it was over at once. The times below only say when Culprit read of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub moments: Option<Moments>,
    pub seen_from: UtcInstant,
    pub seen_until: UtcInstant,
    /// So many analyses of the window told of it.
    pub readings: u32,
}

impl RankedAnswer {
    /// The order of every list: the worst first, then the one that was seen last, and an incident before a finding.
    pub fn compare(&self, other: &Self) -> Ordering {
        let order = |answer: &Self| {
            let is_finding = answer.kind == DerivedAnswerKind::Finding;
            (Reverse(answer.seen_until.clone()), is_finding, answer.case_id.clone())
        };
        other.score.total_cmp(&self.score).then_with(|| order(self).cmp(&order(other)))
    }
}

/// What is wrong here, the worst first.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct RankedAnswers {
    /// How many cases there are, also those for which the list has no room.
    pub cases: u32,
    pub worst: Vec<RankedAnswer>,
}

/// The statement to look at first: its text without values, and the IDs under which the query history has it.
#[derive(Clone, Debug, PartialEq)]
pub struct AnsweredStatement {
    pub kind: AnsweredStatementKind,
    /// `None` if nobody could read it. The case says why.
    pub sql: Option<String>,
    /// Empty if the history has several that fit and doesn't say which one ran.
    pub queries: Vec<NativeQueryIdentity>,
    pub plans: Vec<NativePlanIdentity>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DerivedAnswer {
    pub kind: DerivedAnswerKind,
    /// The same for as long as it is the same case.
    pub case_id: String,
    pub title: String,
    /// What happened, and to whom.
    pub summary: String,
    pub statement: Option<AnsweredStatement>,
    /// Who or what is responsible, how sure that is, what it cost and what it rests on.
    pub case: DerivedCase,
    pub action: Option<String>,
    pub verification: Vec<String>,
    /// What isn't known.
    pub limits: Vec<String>,
}

fn kind_of(known: &DerivedParticipantStatement) -> AnsweredStatementKind {
    match known {
        DerivedParticipantStatement::Responsible { .. } => AnsweredStatementKind::Responsible,
        DerivedParticipantStatement::InRing { statement, .. } if statement.is_only_a_batch() => {
            AnsweredStatementKind::InRingBatch
        }
        DerivedParticipantStatement::InRing { .. } => AnsweredStatementKind::InRing,
        DerivedParticipantStatement::InLine { .. } => AnsweredStatementKind::InLine,
        DerivedParticipantStatement::Supported { statement, .. } if statement.is_only_a_batch() => {
            AnsweredStatementKind::SupportedBatch
        }
        DerivedParticipantStatement::Supported { .. } => AnsweredStatementKind::Supported,
        DerivedParticipantStatement::Disputed { .. } => AnsweredStatementKind::Possible,
        DerivedParticipantStatement::Suffered { .. } => AnsweredStatementKind::Suffered,
        DerivedParticipantStatement::Current { .. } => AnsweredStatementKind::Current,
        DerivedParticipantStatement::Previous { .. } => AnsweredStatementKind::Previous,
    }
}

/// A list shows the beginning of a statement only.
const MOST_SQL_CHARACTERS: usize = 400;
/// So many of those who waited for each other stand in a list. The opened case has all of them.
const MOST_MEMBERS: usize = 2;

impl ListedMember {
    fn of(member: &DerivedParticipant, when: &DerivedWhen) -> Self {
        let waited = member.statements.iter().find_map(|known| match known {
            DerivedParticipantStatement::InRing { statement, relations } => {
                relations.iter().any(|ring| ring.when.is_same(when)).then_some(statement)
            }
            _ => None,
        });
        Self {
            actor: member.actor.clone(),
            sql: waited.and_then(DerivedStatement::own_or_batch_text).map(excerpt),
            is_only_a_batch: waited.is_some_and(DerivedStatement::is_only_a_batch),
            was_ended: member.is(DerivedParticipantRole::Ended),
        }
    }
}

fn excerpt(sql: Cow<'_, str>) -> String {
    format::text_excerpt(&sql, MOST_SQL_CHARACTERS)
}

impl DerivedStatement {
    /// A named counter row or definition can identify the query directly, even without a history lookup.
    /// Keep a lookup's own verdict when it ran. Only history can attach a plan.
    fn query_references(&self) -> (Vec<&NativeQueryIdentity>, Vec<&NativePlanIdentity>) {
        if let Some(history) = &self.history {
            return history.found();
        }
        let query = match &self.identity {
            Some(DerivedStatementIdentity::StatementCounters(id) | DerivedStatementIdentity::QueryHistory(id)) => id,
            _ => return Default::default(),
        };
        (vec![query], Vec::new())
    }
}

impl DerivedCase {
    /// Whatever is blamed comes first, and then what waited: what somebody else ran at that moment is only context. The
    /// participants are saved in the order of their importance, and so are their statements.
    pub(super) fn first_statement(&self) -> Option<(AnsweredStatementKind, &DerivedStatement)> {
        let known = self.participants.entries.iter().flat_map(|participant| {
            let own = participant.statements.iter();
            let own = own.map(|known| (kind_of(known).in_case(self.status), known.statement()));
            let few = participant.narrowed.iter().flat_map(|narrowing| &narrowing.statements);
            let few = few.map(|statement| (AnsweredStatementKind::Possible.in_case(self.status), statement));
            own.chain(few)
        });
        known.filter(|(_, statement)| statement.is_known()).min_by_key(|(kind, statement)| {
            let has_text = statement.sql.is_available() || kind.is_a_batch();
            (*kind.min(&AnsweredStatementKind::Suffered), !has_text, *kind)
        })
    }

    fn in_one_sentence(&self) -> Option<String> {
        // The first reason says how far the cause is known.
        self.headline.as_ref().or(self.confidence.reasons.first()).map(|said| said.text().to_string())
    }

    pub(super) fn listed_statements(&self) -> Option<ListedStatements> {
        if self.status.is_about_a_ring()
            && let Some((when, ring)) = self.participants.last_ring()
        {
            let first: Vec<_> = ring.iter().take(MOST_MEMBERS).map(|member| ListedMember::of(member, when)).collect();
            let more = u32::try_from(ring.len() - first.len()).unwrap_or(u32::MAX);
            return Some(ListedStatements::Ring(ListedRing { first, more }));
        }
        let (kind, _) = self.first_statement()?;
        Some(ListedStatements::First(RankedStatement { kind, sql: self.first_sql().map(excerpt) }))
    }

    fn answered_statement(&self) -> Option<AnsweredStatement> {
        let (kind, first) = self.first_statement()?;
        let (queries, plans) = first.query_references();
        Some(AnsweredStatement {
            kind,
            sql: self.first_sql().map(|sql| sql.into_owned()),
            queries: queries.into_iter().cloned().collect(),
            plans: plans.into_iter().cloned().collect(),
        })
    }
}

impl DerivedIncident {
    pub fn ranked(&self) -> RankedAnswer {
        let case = &self.case;
        RankedAnswer {
            kind: DerivedAnswerKind::Incident,
            case_id: self.entry.episode_id.clone(),
            analysis_id: self.analysis_id.clone(),
            title: self.entry.title.as_str().to_owned(),
            headline: case.in_one_sentence(),
            statements: case.listed_statements(),
            status: case.status,
            confidence: case.confidence.level,
            score: case.impact.score,
            action: Some(self.developer_action.clone()),
            is_open: !self.entry.lifecycle.has_ended(),
            moments: self.entry.moments.clone(),
            seen_from: self.entry.first_seen_at.clone(),
            seen_until: self.entry.last_seen_at.clone(),
            readings: 1,
        }
    }

    pub fn answer(&self) -> DerivedAnswer {
        DerivedAnswer {
            kind: DerivedAnswerKind::Incident,
            case_id: self.entry.episode_id.clone(),
            title: self.entry.title.as_str().to_owned(),
            summary: self.victim_summary.clone(),
            statement: self.case.answered_statement(),
            case: self.case.clone(),
            action: Some(self.developer_action.clone()),
            verification: vec![self.verification.clone()],
            limits: self.entry.reasons.iter().map(|reason| reason.as_str().to_owned()).collect(),
        }
    }
}

impl<F: RecordedFinding> DerivedFinding<F> {
    /// `seen` is the time that its analysis looked at.
    pub fn ranked(&self, analysis_id: &str, seen: [UtcInstant; 2]) -> RankedAnswer {
        let case = &self.case;
        let [seen_from, seen_until] = seen;
        RankedAnswer {
            kind: DerivedAnswerKind::Finding,
            case_id: self.identity.id.as_str().to_owned(),
            analysis_id: analysis_id.to_owned(),
            title: self.finding.title.clone(),
            headline: case.in_one_sentence(),
            statements: case.listed_statements(),
            status: case.status,
            confidence: case.confidence.level,
            score: case.impact.score,
            action: self.finding.fix.as_ref().map(|fix| fix.summary.clone()),
            is_open: !self.finding.inactive,
            moments: None,
            seen_from,
            seen_until,
            readings: 1,
        }
    }

    pub fn answer(&self) -> DerivedAnswer {
        DerivedAnswer {
            kind: DerivedAnswerKind::Finding,
            case_id: self.identity.id.as_str().to_owned(),
            title: self.finding.title.clone(),
            summary: self.finding.summary.clone(),
            statement: self.case.answered_statement(),
            case: self.case.clone(),
            action: self.finding.fix.as_ref().map(|fix| fix.summary.clone()),
            verification: self.finding.verify.clone(),
            limits: self.finding.caveats.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derived_diagnosis::participants::DerivedHistoryMatch;
    use culprit_model::{NativeIdentity, plan::DefinitionPayload};

    #[test]
    fn a_directly_measured_query_keeps_its_scope_but_cannot_supply_a_plan() {
        let query =
            NativeQueryIdentity { query_id: "41".into(), qualifiers: [("database".into(), "books".into())].into() };
        let mut statement = DerivedStatement::new(DefinitionPayload::from_redacted_text("SELECT ?".into()));
        for name in [DerivedStatementIdentity::StatementCounters, DerivedStatementIdentity::QueryHistory] {
            statement.identity = Some(name(query.clone()));
            assert_eq!(statement.query_references(), (vec![&query], vec![]));
        }
        statement.history = Some(DerivedHistoryMatch::Ambiguous {
            queries: vec![query.clone(), NativeQueryIdentity { query_id: "42".into(), ..query }],
            omitted_queries: 0,
            evidence: vec![],
        });
        assert_eq!(statement.query_references(), (vec![], vec![]));
        statement.history = None;
        statement.identity = Some(DerivedStatementIdentity::Native(NativeIdentity::new("41")));
        assert_eq!(statement.query_references(), (vec![], vec![]), "a handle is not a query ID");
    }
}
