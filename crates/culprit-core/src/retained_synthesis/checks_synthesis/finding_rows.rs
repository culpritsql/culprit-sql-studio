//! Exercise the portable admission budget with a real stored finding.
mod tests {
    use super::super::OutputBudget;
    use crate::test_support::captures;
    use culprit_evidence::original_projection::finding::{FindingEvidence, FindingRows};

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
