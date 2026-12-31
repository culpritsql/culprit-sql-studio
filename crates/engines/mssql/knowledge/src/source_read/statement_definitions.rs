//! The texts and plans of the statements that an incident names, as the plan cache still has them after the poll. A
//! statement that isn't there any more is an answer too: nobody has to ask for it again.
use super::{MssqlQuestion, named_statement::NamedStatement, prerequisite::MssqlPrerequisite};
use crate::plan_cache::{definitions::MssqlStatementPlan, runtime::CachedStatementLocator};
use culprit_model::{Result, SourceState, locate_error};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    source_read::SnapshotReceipts,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const STATEMENT_DEFINITIONS_SOURCE: &str = "statement-definitions";
/// The server builds the text of a plan for each of them, and that takes a tenth of a second for a very large one.
pub const MAX_SELECTED_STATEMENTS: usize = 5;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct SelectedStatement {
    /// With what its requests had, so that the answer says it without the capture that named the statement.
    pub named: NamedStatement,
    /// The record with its text and plan. After a complete read, none means that the server has removed the plan.
    pub plan: Option<DiagnosticEvidenceRef>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct StatementDefinitionsAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    /// Every statement of the question, in its order.
    pub statements: Vec<SelectedStatement>,
}

mod report;

/// At least one, and no statement twice.
pub fn admits_selection<'a>(mut statements: impl ExactSizeIterator<Item = &'a CachedStatementLocator>) -> bool {
    let mut earlier: Vec<&CachedStatementLocator> = Vec::new();
    (1..=MAX_SELECTED_STATEMENTS).contains(&statements.len())
        && statements.all(|statement| {
            let is_new = statement.is_valid() && !earlier.iter().any(|earlier| earlier.is_same(statement));
            earlier.push(statement);
            is_new
        })
}

fn select<'a>(
    result: &DiagnosticCaptureRef,
    asked: impl IntoIterator<Item = &'a NamedStatement>,
    plans: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a MssqlStatementPlan)>,
) -> Result<Vec<SelectedStatement>> {
    let invalid = || locate_error!(CollectionStop::InvalidPage.error());
    let mut statements =
        asked.into_iter().map(|named| SelectedStatement { named: named.clone(), plan: None }).collect::<Vec<_>>();
    for (receipt, found) in plans {
        let statement = statements.get_mut(found.place as usize).ok_or_else(invalid)?;
        let is_its_own = statement.named.locator.is_same(&found.locator)
            && matches_receipt(receipt, result)
            && definition_key(receipt) == Some(found.key()?.as_str());
        if !is_its_own || statement.plan.replace(receipt.clone()).is_some() {
            return Err(invalid());
        }
    }
    Ok(statements)
}

fn definition_key(receipt: &DiagnosticEvidenceRef) -> Option<&str> {
    match &receipt.native_key {
        NativeRecordIdentity::ObjectDefinition { source, key } if source == STATEMENT_DEFINITIONS_SOURCE => Some(key),
        _ => None,
    }
}

fn matches_receipt(receipt: &DiagnosticEvidenceRef, result: &DiagnosticCaptureRef) -> bool {
    receipt.is_valid() && receipt.belongs_to(result) && definition_key(receipt).is_some()
}

impl StatementDefinitionsAnswer {
    pub fn from_plans<'a, Row>(
        read: SnapshotReceipts,
        prerequisite: &'a MssqlPrerequisite<Row>,
        plans: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a MssqlStatementPlan)>,
    ) -> Result<Self> {
        let asked = prerequisite.statements().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        let answer = Self {
            statements: select(&read.result, asked, plans)?,
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        let asked = self.statements.iter().map(|statement| statement.named.clone()).collect::<Vec<_>>();
        let has_plans = self.plans().next().is_some();
        let authority = super::authority(MssqlQuestion::StatementDefinitions);
        self.result.follows_local_read(crate::ID, authority, &self.basis, &self.basis_context, &self.result_context)
            && NamedStatement::are_askable(&asked)
            && self.plans().all(|receipt| matches_receipt(receipt, &self.result))
            && match self.source_state {
                SourceState::Collected => has_plans,
                SourceState::Partial => true,
                SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => !has_plans,
            }
    }

    pub fn matches_prerequisite<Row>(&self, prerequisite: &MssqlPrerequisite<Row>) -> bool {
        prerequisite
            .statements()
            .is_some_and(|asked| asked.iter().eq(self.statements.iter().map(|statement| &statement.named)))
    }

    /// A plan that is missing from an incomplete archive doesn't take the saved answer back. One that the answer
    /// doesn't know does.
    pub fn verify_selection<'a>(
        &'a self,
        read_complete: bool,
        plans: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a MssqlStatementPlan)>,
    ) -> Result<()> {
        let found = select(&self.result, self.statements.iter().map(|statement| &statement.named), plans)?;
        let agrees = match read_complete {
            true => found == self.statements,
            false => found.iter().zip(&self.statements).all(|(found, saved)| found.plan.is_none() || found == saved),
        };
        agrees.then_some(()).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn plans(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.statements.iter().filter_map(|statement| statement.plan.as_ref())
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.plans())
    }
}

#[cfg(test)]
mod tests;
