//! One output budget and strict original/projected duplicate policy serves every retained finding input.
use super::*;
use culprit_core::locate_error;
use std::collections::BTreeMap;

pub(super) struct FindingRows<'a> {
    rows: Vec<DerivedFinding>,
    identities: BTreeMap<&'a str, (&'a Finding, usize)>,
}
impl<'a> FindingRows<'a> {
    pub fn new() -> Self {
        Self { rows: vec![], identities: BTreeMap::new() }
    }
    pub fn admit(
        &mut self,
        original: &'a Finding,
        mut projected: DerivedFinding,
        engine: Engine,
        budget: &mut OutputBudget,
    ) -> Result<()> {
        projected.redact(engine);
        self.admit_projected(original, projected, budget)
    }

    pub fn admit_from_snapshot(
        &mut self,
        original: &'a Finding,
        mut projected: DerivedFinding,
        snapshot: &Snapshot,
        engine: RetainedAccess<'_>,
        budget: &mut OutputBudget,
    ) -> Result<()> {
        let RetainedAccess::Admitted { roster, owner } = engine else {
            return self.admit(original, projected, engine.id(), budget);
        };
        let snapshot = ResolvedSnapshot::open(snapshot, roster, owner)?;
        projected.finding = culprit_core::redact::redact_finding_in(&projected.finding, &snapshot)?;
        redact_links(&mut projected, owner.grammar());
        self.admit_projected(original, projected, budget)
    }

    pub fn admit_projected(
        &mut self,
        original: &'a Finding,
        projected: DerivedFinding,
        budget: &mut OutputBudget,
    ) -> Result<()> {
        if let Some((previous, position)) = self.identities.get(original.id.as_str()) {
            if *previous != original || self.rows[*position] != projected {
                return Err(locate_error!(invalid()));
            }
            return Ok(());
        }
        budget.admit(&projected)?;
        self.identities.insert(&original.id, (original, self.rows.len()));
        self.rows.push(projected);
        Ok(())
    }
    pub fn finish(self) -> Vec<DerivedFinding> {
        self.rows
    }
}

pub(super) fn redact_links(projected: &mut DerivedFinding, grammar: &culprit_core::dialect::GrammarProfile) {
    if let Some(query) = &mut projected.query
        && let DefinitionPayload::Available { text, .. } = &query.sql
    {
        query.sql = DefinitionPayload::sql_with_grammar(text, grammar);
    }
    if let Some(cause) = &mut projected.cause {
        cause.summary = culprit_core::redact::redact_prose_in_mode_for_grammar(&cause.summary, grammar, false);
    }
}
