//! The texts and plans of the statements that an incident names, as the plan cache still has them after the poll. A
//! statement that isn't there any more is an answer too: nobody has to ask for it again.
use super::prerequisite::MssqlPrerequisite;
use crate::plan_cache::{definitions::MssqlCachedDefinition, runtime::CachedStatementLocator};
use culprit_model::{Result, SourceState, locate_error};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    source_read::SnapshotReceipts,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const STATEMENT_DEFINITIONS_SOURCE: &str = "statement-definitions";
/// One statement of the server reads this many, so a read of more would hold the connection for longer.
pub const MAX_SELECTED_STATEMENTS: usize = 16;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct SelectedStatement {
    pub locator: CachedStatementLocator,
    /// The records with its text and plan, more than one if it was compiled again. After a complete read, none means
    /// that the cache of this database doesn't have the statement: it was removed, or it has never run to its end.
    pub definitions: Vec<DiagnosticEvidenceRef>,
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

/// Between one and sixteen different statements.
pub fn admits_selection(statements: &[CachedStatementLocator]) -> bool {
    (1..=MAX_SELECTED_STATEMENTS).contains(&statements.len())
        && statements.iter().enumerate().all(|(at, statement)| {
            statement.is_valid() && !statements[..at].iter().any(|earlier| earlier.is_same(statement))
        })
}

fn select<'a>(
    result: &DiagnosticCaptureRef,
    asked: impl IntoIterator<Item = &'a CachedStatementLocator>,
    definitions: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlCachedDefinition)>>,
) -> Result<Vec<SelectedStatement>> {
    let invalid = || locate_error!(CollectionStop::InvalidPage.error());
    let mut statements = asked
        .into_iter()
        .map(|locator| SelectedStatement { locator: locator.clone(), definitions: Vec::new() })
        .collect::<Vec<_>>();
    for definition in definitions {
        let (receipt, definition) = definition?;
        let key = definition.context.identity.proof()?;
        if !matches_receipt(receipt, result) || definition_key(receipt) != Some(key.as_str()) {
            return Err(invalid());
        }
        let statement = statements.iter_mut().find(|statement| statement.locator.finds(&definition.context));
        statement.ok_or_else(invalid)?.definitions.push(receipt.clone());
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
    pub fn from_definitions<'a, Row>(
        read: SnapshotReceipts,
        prerequisite: &'a MssqlPrerequisite<Row>,
        definitions: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlCachedDefinition)>>,
    ) -> Result<Self> {
        let asked = prerequisite.statements().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        let answer = Self {
            statements: select(&read.result, asked, definitions)?,
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn is_valid(&self) -> bool {
        let asked = self.statements.iter().map(|statement| statement.locator.clone()).collect::<Vec<_>>();
        let has_definitions = self.definitions().next().is_some();
        self.result.follows_local_read(crate::ID, &self.basis, &self.basis_context, &self.result_context)
            && admits_selection(&asked)
            && self.definitions().all(|receipt| matches_receipt(receipt, &self.result))
            && match self.source_state {
                SourceState::Collected => has_definitions,
                SourceState::Partial => true,
                SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => !has_definitions,
            }
    }

    pub fn matches_prerequisite<Row>(&self, prerequisite: &MssqlPrerequisite<Row>) -> bool {
        prerequisite
            .statements()
            .is_some_and(|asked| asked.iter().eq(self.statements.iter().map(|statement| &statement.locator)))
    }

    /// A definition that is missing from an incomplete archive doesn't take the saved answer back. One that the answer
    /// doesn't know does.
    pub fn verify_selection<'a>(
        &'a self,
        read_complete: bool,
        definitions: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlCachedDefinition)>>,
    ) -> Result<()> {
        let found = select(&self.result, self.statements.iter().map(|statement| &statement.locator), definitions)?;
        let agrees = match read_complete {
            true => found == self.statements,
            false => found.iter().zip(&self.statements).all(|(found, saved)| {
                found.definitions.iter().all(|definition| saved.definitions.contains(definition))
            }),
        };
        agrees.then_some(()).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub fn definitions(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.statements.iter().flat_map(|statement| &statement.definitions)
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.definitions())
    }
}

#[cfg(test)]
mod tests;
