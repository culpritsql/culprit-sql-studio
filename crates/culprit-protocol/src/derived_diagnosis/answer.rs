//! What a reader gets of a case, whether an incident or a finding tells it. Somebody who asks what is wrong doesn't have to
//! know the difference. It only puts together what is saved.
use super::{
    DerivedCase, DerivedFinding, DerivedIncident, RecordedFinding,
    participants::{DerivedHistoryMatch, DerivedParticipantStatement, DerivedStatement},
};
use culprit_model::{NativePlanIdentity, NativeQueryIdentity, derived_diagnosis::DerivedAttributionStatus};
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
            DerivedParticipantStatement::Responsible { .. }
                if status == DerivedAttributionStatus::StatementConfirmed =>
            {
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
