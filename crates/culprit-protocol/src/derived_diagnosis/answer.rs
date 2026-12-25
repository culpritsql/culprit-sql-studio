//! What a reader gets of a case, whether an incident or a finding tells it. Somebody who asks what is wrong doesn't have to
//! know the difference. It only puts together what is saved.
use super::{
    DerivedCase, DerivedFinding, DerivedIncident, RecordedFinding,
    participants::{DerivedHistoryMatch, DerivedParticipantStatement, DerivedStatement},
};
use crate::DiagnosticLifecycle;
use culprit_model::{
    NativePlanIdentity, NativeQueryIdentity, UtcInstant, derived_diagnosis::DerivedAttributionStatus,
    finding::Confidence, format,
};
use serde::{Deserialize, Serialize};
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

/// What the statement of an answer is in its case. The first ones say most.
#[derive(
    Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, culprit_model::EngineOwners,
)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model)]
pub enum AnsweredStatementKind {
    Responsible,
    /// There is a reason why it may be responsible, and no proof.
    Supported,
    /// One of a few statements is responsible, and nothing says which. Or two proofs name different ones.
    Possible,
    /// It waited or failed.
    Suffered,
    /// The session of a participant ran it at that moment. It isn't blamed for anything.
    Current,
    Previous,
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
    pub statement: Option<AnsweredStatementKind>,
    /// The beginning of its text, without values.
    pub sql: Option<String>,
    pub status: DerivedAttributionStatus,
    pub confidence: Confidence,
    /// From 0 to 100. Incidents and findings are on the same scale.
    pub score: f64,
    pub action: Option<String>,
    /// It still goes on, as far as the newest answer knows.
    pub is_open: bool,
    pub seen_from: UtcInstant,
    pub seen_until: UtcInstant,
    /// So many analyses of the window told of it.
    pub readings: u32,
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
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct AnsweredStatement {
    pub kind: AnsweredStatementKind,
    /// `None` if nobody could read it. The case says why.
    pub sql: Option<String>,
    /// Empty if the history has several that fit and doesn't say which one ran.
    pub queries: Vec<NativeQueryIdentity>,
    pub plans: Vec<NativePlanIdentity>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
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

impl AnsweredStatementKind {
    /// A proof is about one wait. Whether it settles the case is what the status of the case says, and nothing here may
    /// say more than that.
    fn of(known: &DerivedParticipantStatement, status: DerivedAttributionStatus) -> Self {
        match known {
            DerivedParticipantStatement::Responsible { .. } if status.is_about_a_proven_statement() => {
                Self::Responsible
            }
            DerivedParticipantStatement::Responsible { .. } | DerivedParticipantStatement::Supported { .. } => {
                Self::Supported
            }
            DerivedParticipantStatement::Disputed { .. } => Self::Possible,
            DerivedParticipantStatement::Suffered { .. } => Self::Suffered,
            DerivedParticipantStatement::Current { .. } => Self::Current,
            DerivedParticipantStatement::Previous { .. } => Self::Previous,
        }
    }
}

/// A list shows the beginning of a statement only.
const MOST_SQL_CHARACTERS: usize = 400;

impl DerivedCase {
    /// Whatever is blamed comes first, and then what waited: what somebody else ran at that moment is only context. The
    /// participants are saved in the order of their importance, and so are their statements.
    pub(super) fn first_statement(&self) -> Option<(AnsweredStatementKind, &DerivedStatement)> {
        let known = self.participants.entries.iter().flat_map(|participant| {
            let own = participant.statements.iter();
            let own = own.map(|known| (AnsweredStatementKind::of(known, self.status), known.statement()));
            let few = participant.narrowed.iter().flat_map(|narrowing| &narrowing.statements);
            own.chain(few.map(|statement| (AnsweredStatementKind::Possible, statement)))
        });
        known.filter(|(_, statement)| statement.is_known()).min_by_key(|(kind, statement)| {
            (*kind.min(&AnsweredStatementKind::Suffered), !statement.sql.is_available(), *kind)
        })
    }

    fn in_one_sentence(&self) -> Option<String> {
        // The first reason says how far the cause is known.
        self.headline.as_ref().or(self.confidence.reasons.first()).map(|said| said.as_str().to_owned())
    }

    fn answered_statement(&self) -> Option<AnsweredStatement> {
        let (kind, first) = self.first_statement()?;
        let (queries, plans) = first.history.as_ref().map(DerivedHistoryMatch::found).unwrap_or_default();
        Some(AnsweredStatement {
            kind,
            sql: self.first_sql().map(str::to_owned),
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
            statement: case.first_statement().map(|(kind, _)| kind),
            sql: case.first_sql().map(|sql| format::text_excerpt(sql, MOST_SQL_CHARACTERS)),
            status: case.status,
            confidence: case.confidence.level,
            score: case.impact.score,
            action: Some(self.developer_action.clone()),
            is_open: self.entry.lifecycle != DiagnosticLifecycle::Resolved,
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
            case_id: self.finding.id.to_string(),
            analysis_id: analysis_id.to_owned(),
            title: self.finding.title.clone(),
            headline: case.in_one_sentence(),
            statement: case.first_statement().map(|(kind, _)| kind),
            sql: case.first_sql().map(|sql| format::text_excerpt(sql, MOST_SQL_CHARACTERS)),
            status: case.status,
            confidence: case.confidence.level,
            score: case.impact.score,
            action: self.finding.fix.as_ref().map(|fix| fix.summary.clone()),
            is_open: !self.finding.inactive,
            seen_from,
            seen_until,
            readings: 1,
        }
    }

    pub fn answer(&self) -> DerivedAnswer {
        DerivedAnswer {
            kind: DerivedAnswerKind::Finding,
            case_id: self.finding.id.to_string(),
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
