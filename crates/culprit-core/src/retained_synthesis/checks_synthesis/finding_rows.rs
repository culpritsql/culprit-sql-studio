//! One output budget and strict original/projected duplicate policy serves every retained finding input.
#[cfg(test)]
use super::SubjectKind;
use super::{DerivedFinding, Finding, OutputBudget, ResolvedSnapshot, Result, RetainedAccess, invalid};
use crate::SnapshotDraft as Snapshot;
#[cfg(test)]
use culprit_model::finding::{CatalogObjectRef, Subject};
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
        projected.project_links(owner.spec());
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

#[cfg(test)]
mod tests {
    use super::{CatalogObjectRef, FindingRows, OutputBudget, RetainedAccess, Subject, SubjectKind};
    use crate::SnapshotDraft as Snapshot;
    use crate::test_support::captures;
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
        let (source, mut row) = captures::finding();
        let crate::telemetry::SourceObservation::DerivedDiagnosis(description) = source.observation else {
            panic!("expected a retained diagnosis")
        };
        let envelope =
            crate::DerivedDiagnosis { description: *description, incidents: vec![], findings: vec![], changes: vec![] };
        row.finding.subject = Subject { kind: SubjectKind::Index, name: name.into() };
        row.finding.facts.catalog_refs = vec![
            CatalogObjectRef::Column { schema: "shop".into(), table: "orders".into(), column: "status".into() },
            CatalogObjectRef::Index { schema: "shop".into(), table: "orders".into(), index: "ix_orders_status".into() },
        ];
        row.finding.facts.histogram_columns = vec![name.into()];
        row.finding.facts.index_keys = vec![name.into()];
        for roster in [
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap(),
            culprit_portable_roster::builtin_roster(),
        ] {
            let access = RetainedAccess::resolve(&roster, culprit_portable_roster::engine_ids::MYSQL).unwrap();
            let mut rows = FindingRows::new();
            let mut budget = OutputBudget::for_replay(&envelope).unwrap();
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
