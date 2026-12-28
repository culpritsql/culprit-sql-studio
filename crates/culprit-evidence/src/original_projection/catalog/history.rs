//! Only the primary structural capture can report a change. The native owner decides
//! what changed. Original row positions survive until the final disclosure.
use super::{
    pair::{CatalogPair, SelectedPair},
    selection::Original,
};
use crate::original_projection::{
    invalid,
    state::{SnapshotEnvelope, complete_catalog},
};
use culprit_model::{
    EngineId, Result, derived_diagnosis::DerivedContextIssue as Issue, events::ChangeEvent, locate_error,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, RetainedRecord,
    derived_diagnosis::{DerivedChangeEvaluation, JUDGED_INPUT},
    saved_catalog::{CatalogChange, CatalogFamily, ChangedObject},
};

pub struct CatalogHistory<'a, Row: RetainedRecord> {
    pub(super) family: CatalogFamily,
    pub(super) selected: SelectedPair<'a, Row>,
}

pub struct CatalogComparison<'a, Row: RetainedRecord> {
    family: CatalogFamily,
    pair: CatalogPair<'a, Row>,
    changes: Vec<CatalogChange>,
}

pub struct CatalogChanges<'a, Row: RetainedRecord, Identity> {
    pub(crate) pair: CatalogPair<'a, Row>,
    family: CatalogFamily,
    pub(crate) events: Vec<(ChangeEvent<Identity>, ChangedObject)>,
}

impl<'a, Row: RetainedRecord> CatalogHistory<'a, Row>
where
    Row::Source: SnapshotEnvelope,
{
    pub fn compare(
        self,
        owner: &EngineId,
        issues: &mut Vec<Issue>,
        read: impl FnOnce(
            CatalogFamily,
            Original<'a, Row>,
            Original<'a, Row>,
        ) -> Result<std::result::Result<Vec<CatalogChange>, Issue>>,
    ) -> Result<Option<CatalogComparison<'a, Row>>> {
        let SelectedPair { pair, issues: gaps } = self.selected;
        if !gaps.is_empty() {
            issues.extend(gaps);
            return Ok(None);
        }
        let Some(pair) = pair else { return Ok(None) };
        if let Err(issue) = pair.require_database(owner) {
            issues.push(issue);
            return Ok(None);
        }
        if pair.current_input != JUDGED_INPUT || !complete_catalog(pair.previous) || !complete_catalog(pair.current) {
            issues.push(Issue::PartialCatalog);
            return Ok(None);
        }
        match read(self.family, pair.previous, pair.current)? {
            Ok(changes) => Ok(Some(CatalogComparison { family: self.family, pair, changes })),
            Err(issue) => {
                issues.push(issue);
                Ok(None)
            }
        }
    }
}

impl<'a, Row: RetainedRecord> CatalogComparison<'a, Row> {
    pub fn interpret<Identity>(
        self,
        describe: impl Fn(CatalogFamily, &CatalogChange, (&str, &str)) -> Option<ChangeEvent<Identity>>,
    ) -> Result<CatalogChanges<'a, Row, Identity>> {
        let Self { family, pair, changes } = self;
        let mut events = Vec::with_capacity(changes.len());
        let bounds = (pair.observed_after.as_str(), pair.observed_until.as_str());
        for change in changes {
            let event = describe(family, &change, bounds).ok_or_else(|| locate_error!(invalid()))?;
            events.push((event, change.rows));
        }
        Ok(CatalogChanges { pair, family, events })
    }
}

impl<Row: RetainedRecord, Identity> CatalogChanges<'_, Row, Identity> {
    pub(crate) fn evaluation(&self) -> DerivedChangeEvaluation {
        DerivedChangeEvaluation::Catalog {
            family: self.family,
            previous_input: self.pair.previous_input,
            current_input: self.pair.current_input,
            observed_after: self.pair.observed_after.clone(),
            observed_until: self.pair.observed_until.clone(),
        }
    }
}

impl<Row: RetainedRecord> CatalogPair<'_, Row> {
    pub(crate) fn references(&self, rows: ChangedObject) -> Result<Vec<DiagnosticEvidenceRef>> {
        Ok(match rows {
            ChangedObject::Appeared { current } => vec![self.current.reference(current)?],
            ChangedObject::Disappeared { previous } => vec![self.previous.reference(previous)?],
            ChangedObject::Changed { previous, current } => {
                vec![self.previous.reference(previous)?, self.current.reference(current)?]
            }
        })
    }
}
