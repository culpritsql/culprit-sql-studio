//! One output budget and strict original/projected duplicate policy serves every retained finding input.
use super::{
    DefinitionPayload, DerivedFinding, Finding, OutputBudget, ResolvedSnapshot, Result, RetainedAccess, SubjectKind,
    invalid,
};
use crate::SnapshotDraft as Snapshot;
#[cfg(test)]
use crate::{CatalogObjectRef, Subject};
use culprit_model::locate_error;
use std::collections::BTreeMap;

pub(super) struct FindingRows<'a> {
    rows: Vec<DerivedFinding>,
    identities: BTreeMap<&'a str, (&'a Finding, usize)>,
}
impl<'a> FindingRows<'a> {
    pub fn new() -> Self {
        Self { rows: vec![], identities: BTreeMap::new() }
    }
    pub fn admit_from_snapshot(
        &mut self,
        original: &'a Finding,
        mut projected: DerivedFinding,
        snapshot: &Snapshot,
        engine: RetainedAccess<'_>,
        budget: &mut OutputBudget,
    ) -> Result<()> {
        let roster = engine.roster();
        let owner = engine.owner();
        let snapshot = ResolvedSnapshot::open(snapshot, roster, owner)?;
        projected.finding = crate::redact::redact_finding_in(&projected.finding, &snapshot)?;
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

pub(super) fn redact_links(projected: &mut DerivedFinding, grammar: &crate::dialect::GrammarProfile) {
    if let Some(query) = &mut projected.query
        && let DefinitionPayload::Available { text, .. } = &query.sql
    {
        query.sql = DefinitionPayload::sql_with_grammar(text, grammar);
    }
    if let Some(cause) = &mut projected.cause {
        cause.summary = crate::redact::redact_prose_in_mode_for_grammar(&cause.summary, grammar, false);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BTreeMap, CatalogObjectRef, DefinitionPayload, DerivedFinding, Finding, FindingRows, OutputBudget,
        ResolvedSnapshot, Result, RetainedAccess, Subject, SubjectKind, invalid, locate_error, redact_links,
    };
    use crate::SnapshotDraft as Snapshot;
    use crate::evidence::test_support::derived_diagnosis_output;
    use serde_json::json;

    #[test]
    fn derived_findings_cannot_corroborate_a_bound_name_from_another_table() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mysql-demo.json")).unwrap();
        let name = r#"item "derived-display-canary""#;
        snapshot.columns.iter_mut().find(|row| row.table == "customers" && row.name == "name").unwrap().name =
            name.into();
        snapshot
            .indexes
            .iter_mut()
            .find(|row| row.table == "customers" && row.name == "ix_customers_region")
            .unwrap()
            .name = name.into();
        let (_, mut envelope) = derived_diagnosis_output(false, false);
        let mut row = envelope.findings.remove(0);
        row.finding.subject = Subject { kind: SubjectKind::Index, name: name.into() };
        row.finding.facts.catalog_refs = vec![
            CatalogObjectRef::Column { schema: "shop".into(), table: "orders".into(), column: "status".into() },
            CatalogObjectRef::Index { schema: "shop".into(), table: "orders".into(), index: "ix_orders_status".into() },
        ];
        row.finding.facts.histogram_columns = vec![name.into()];
        row.finding.facts.index_keys = vec![name.into()];
        for roster in [
            culprit_portable_roster::builtin_subset(&[crate::engine_ids::MYSQL]).unwrap(),
            culprit_portable_roster::builtin_roster(),
        ] {
            let access = RetainedAccess::resolve(&roster, crate::engine_ids::MYSQL).unwrap();
            let mut rows = FindingRows::new();
            let mut budget = OutputBudget::new(&envelope).unwrap();
            rows.admit_from_snapshot(&row.finding, row.clone(), &snapshot, access, &mut budget).unwrap();
            let output = serde_json::to_value(rows.finish()).unwrap();
            let finding = &output[0]["finding"];
            assert_eq!(finding["subject"]["name"], json!("…"));
            assert_eq!(finding["facts"]["histogram_columns"], json!(["…"]));
            assert_eq!(finding["facts"]["index_keys"], json!(["…"]));
            assert_eq!(finding["facts"]["catalog_refs"], json!(row.finding.facts.catalog_refs));
            assert_eq!(finding["id"], json!(row.finding.id));
            assert!(!output.to_string().contains("derived-display-canary"));
        }
    }
}
