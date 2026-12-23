//! Exercise disclosure with real snapshot bindings and the portable admission budget.
mod tests {
    use super::super::{OutputBudget, ResolvedSnapshot, RetainedAccess, SubjectKind};
    use crate::SnapshotDraft as Snapshot;
    use crate::test_support::captures;
    use culprit_evidence::original_projection::finding::{FindingEvidence, FindingRows};
    use culprit_model::finding::{CatalogObjectRef, Subject};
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
            let mut budget = OutputBudget::for_replay(&envelope).unwrap();
            let mut rows =
                FindingRows::new(&envelope.description, row.database.clone(), access.owner().spec(), &mut budget);
            let resolved = ResolvedSnapshot::open(&snapshot, access.roster(), access.owner()).unwrap();
            let shown = crate::redact::redact_finding_in(&row.finding, &resolved).unwrap();
            rows.admit(&row.finding, shown, FindingEvidence { inputs: row.inputs.clone(), query: row.query.clone() })
                .unwrap();
            let output = serde_json::to_value(rows.finish()).unwrap();
            let finding = &output[0]["finding"];
            assert_eq!(finding["subject"]["name"], json!("…"));
            assert_eq!(finding["facts"]["histogram_columns"], json!(["…"]));
            assert_eq!(finding["facts"]["index_keys"], json!(["…"]));
            // A MySQL schema is a database, and a database's name is private.
            let mut catalog_refs = json!(row.finding.facts.catalog_refs);
            for name in catalog_refs.as_array_mut().unwrap() {
                name["schema"] = json!("[redacted]");
            }
            assert_eq!(finding["facts"]["catalog_refs"], catalog_refs);
            assert_eq!(finding["id"], json!(row.finding.id));
            assert!(!output.to_string().contains("derived-display-canary"));
        }
    }

    #[test]
    fn finding_identity_requires_equal_originals_and_projections_and_charges_only_once() {
        let (source, row) = captures::finding();
        let crate::telemetry::SourceObservation::DerivedDiagnosis(description) = source.observation else { panic!() };
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&source.target.engine()).unwrap();
        let mut budget = OutputBudget::new(&(), 1_000_000, 1, 1_000_000, 0).unwrap();
        let mut rows = FindingRows::new(&description, row.database.clone(), owner.spec(), &mut budget);
        let evidence = || FindingEvidence { inputs: row.inputs.clone(), query: row.query.clone() };
        let original = &row.finding;
        rows.admit(original, original.clone(), evidence()).unwrap();
        rows.admit(original, original.clone(), evidence()).unwrap();
        let mut changed = original.clone();
        changed.summary.push_str(" independent claim");
        assert!(rows.admit(&changed, original.clone(), evidence()).is_err());
        assert!(rows.admit(original, changed, evidence()).is_err());
        let mut substituted = evidence();
        substituted.inputs.clear();
        assert!(!row.inputs.is_empty());
        assert!(rows.admit(original, original.clone(), substituted).is_err());
        let mut another = original.clone();
        another.id = culprit_model::FindingId::new(&original.check, "different").unwrap();
        assert!(rows.admit(original, another.clone(), evidence()).is_err());
        assert!(rows.admit(&another, another.clone(), evidence()).is_err());
        assert_eq!(rows.finish().len(), 1);
    }
}
