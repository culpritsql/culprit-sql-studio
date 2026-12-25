//! Exercise the portable admission budget with a real stored finding.
mod tests {
    use super::super::OutputBudget;
    use crate::test_support::captures;
    use culprit_evidence::original_projection::finding::{FindingEvidence, FindingLinks, FindingRows};
    use culprit_model::{
        NativePlanIdentity, NativeQueryIdentity, TelemetryInterval, WaitClass,
        finding::FindingStatement,
        identity::MAX_NATIVE_QUALIFIERS,
        plan::{DefinitionPayload, digest},
        workload::{
            RecordedTotals, RecordedWaits,
            family::{
                FamilyBasis, FamilyMember, MAX_FAMILY_MEMBERS, MAX_FAMILY_PERIODS, OmittedMembers, RecordedPeriod,
                RecordedWork, StatementFamily, StatementId,
            },
        },
    };
    use culprit_protocol::{
        DiagnosticEvidenceRef,
        derived_diagnosis::{
            DerivedDiagnosisDescription, DerivedQuery, MAX_DERIVED_RECORD_BYTES, MAX_DERIVED_REFERENCES,
            MAX_DERIVED_SQL_BYTES,
        },
    };
    use std::collections::BTreeMap;

    fn stored() -> (DerivedDiagnosisDescription, culprit_model::Engine, crate::DerivedFinding) {
        let (source, row) = captures::finding();
        let owner = culprit_portable_roster::builtin_roster().require(&source.target.engine()).unwrap();
        let crate::telemetry::SourceObservation::DerivedDiagnosis(description) = source.observation else { panic!() };
        (*description, owner, row)
    }

    fn links(inputs: &[DiagnosticEvidenceRef]) -> FindingLinks {
        FindingLinks::first(inputs.iter().cloned().map(Ok)).unwrap()
    }

    #[test]
    fn finding_identity_requires_equal_originals_and_projections_and_charges_only_once() {
        let (description, owner, row) = stored();
        let mut budget = OutputBudget::new(&(), 1_000_000, 1, 1_000_000, 0).unwrap();
        let mut rows = FindingRows::new(&description, row.database.clone(), owner.spec(), &mut budget);
        let evidence = || FindingEvidence { links: links(&row.inputs), query: row.query.clone() };
        let original = &row.finding;
        rows.admit(original, original.clone(), evidence()).unwrap();
        rows.admit(original, original.clone(), evidence()).unwrap();
        let mut changed = original.clone();
        changed.summary.push_str(" independent claim");
        assert!(rows.admit(&changed, original.clone(), evidence()).is_err());
        assert!(rows.admit(original, changed, evidence()).is_err());
        let substituted = FindingEvidence { links: links(&[]), query: row.query.clone() };
        assert!(!row.inputs.is_empty());
        assert!(rows.admit(original, original.clone(), substituted).is_err());
        let mut another = original.clone();
        another.id = culprit_model::FindingId::new(&original.check, "different").unwrap();
        assert!(rows.admit(original, another.clone(), evidence()).is_err());
        assert!(rows.admit(&another, another.clone(), evidence()).is_err());
        assert_eq!(rows.finish().len(), 1);
    }

    /// 256 links take most of a saved row. The rest has to be enough for the longest statement that it may hold.
    #[test]
    fn a_long_statement_costs_a_finding_some_links_and_never_the_analysis() {
        let (description, owner, row) = stored();
        let inputs = (0..MAX_DERIVED_REFERENCES as u32 + 44).map(|ordinal| {
            let mut link = row.inputs[0].clone();
            (link.record_id, link.row_ordinal) = (digest(&ordinal.to_be_bytes()), ordinal);
            link
        });
        let inputs = inputs.collect::<Vec<_>>();
        let mut shown = Vec::new();
        for columns in [1, (MAX_DERIVED_SQL_BYTES - 40) / 13] {
            let text = format!("SELECT {}id FROM orders", "orders.note, ".repeat(columns));
            let sql = DefinitionPayload::from_redacted_text(text.clone());
            let identity = serde_json::from_value(serde_json::json!({"query_id": "17", "qualifiers": {}})).unwrap();
            let query = Some(DerivedQuery { identity, reference: row.inputs[0].clone(), sql });
            let mut budget = OutputBudget::for_replay(&()).unwrap();
            let mut rows = FindingRows::new(&description, row.database.clone(), owner.spec(), &mut budget);
            rows.admit(&row.finding, row.finding.clone(), FindingEvidence { links: links(&inputs), query }).unwrap();
            let saved = rows.finish().remove(0);
            assert!(saved.is_valid());
            let statement = &saved.query.as_ref().unwrap().sql;
            assert!(matches!(statement, DefinitionPayload::Available { text: saved, .. } if *saved == text));
            let missing = saved.unlinked_inputs.unwrap().get() as usize;
            assert_eq!(saved.inputs.len() + missing, inputs.len(), "every row has a link or is counted");
            assert_eq!(saved.inputs, inputs[..saved.inputs.len()]);
            assert_eq!(
                serde_json::from_str::<crate::DerivedFinding>(&serde_json::to_string(&saved).unwrap()).unwrap(),
                saved
            );
            assert!(saved.unlinked_note().unwrap().contains(&format!(" {missing} more original rows")));
            shown.push(saved.inputs.len());
        }
        assert_eq!(shown[0], MAX_DERIVED_REFERENCES);
        assert!((200..MAX_DERIVED_REFERENCES).contains(&shown[1]), "{shown:?}");
    }

    /// Every ID and every name is as long as a source may make it, in letters of three bytes.
    #[test]
    fn a_statement_with_the_longest_ids_has_room_and_costs_neither_its_finding_nor_the_analysis() {
        let (description, owner, mut row) = stored();
        let longest = |name: &str, at: usize| {
            let end = format!("{name}{at}");
            let letters = (512 - end.len()) / 3;
            format!("{}{end}", "\u{8a9e}".repeat(letters))
        };
        let qualifiers = |name: &str| -> BTreeMap<_, _> {
            (0..MAX_NATIVE_QUALIFIERS).map(|at| (longest(name, at), longest("value", at))).collect()
        };
        let waits = WaitClass::ALL.iter().map(|class| (*class, 123_456_789.125)).collect();
        let work = RecordedWork {
            calls: 9_007_199_254_740.0,
            longest_ms: Some(123_456_789.125),
            totals: RecordedTotals {
                waits: Some(RecordedWaits { known_ms: waits, unassigned_ms: 123_456_789.125 }),
                ..RecordedTotals::nothing()
            },
            ..RecordedWork::nothing()
        };
        let hour = |at: usize| {
            let time = |hour: usize| format!("2030-05-06T{hour:02}:00:00.000000000Z");
            let interval = TelemetryInterval { native_id: longest("hour", at), from: time(at), until: time(at + 1) };
            RecordedPeriod::one(interval, work.clone())
        };
        let hours: Vec<_> = (0..MAX_FAMILY_PERIODS).map(hour).collect();
        let member = |at: usize| {
            let query = NativeQueryIdentity { query_id: longest("query", at), qualifiers: qualifiers("query") };
            let plan = |at: usize| NativePlanIdentity {
                plan_id: longest("plan", at),
                query: query.clone(),
                qualifiers: qualifiers("plan"),
            };
            FamilyMember {
                object: Some(longest("object", at)),
                plans: (0..4).map(plan).collect(),
                periods: hours.clone(),
                query,
            }
        };
        let digest = digest(b"text");
        let statement = StatementFamily {
            id: StatementId::HashAndText { hash: longest("hash", 0), schema: None, text_digest: digest.clone() },
            basis: FamilyBasis::VerifiedDefinition,
            text_digest: Some(digest),
            differs_in: Default::default(),
            also_in_callers: false,
            members: (0..MAX_FAMILY_MEMBERS).map(member).collect(),
            omitted: Some(OmittedMembers { members: 24, periods: hours.clone() }),
        };
        assert!(statement.is_valid());
        let whole = statement.work();
        let recorded = FindingStatement { statement, shares: vec![], call_pattern: None, omitted_plans: 0 };
        row.finding.facts.recorded_statement = Some(Box::new(recorded));
        let sql = DefinitionPayload::from_redacted_text("x".repeat(MAX_DERIVED_SQL_BYTES));
        let identity = serde_json::from_value(serde_json::json!({"query_id": "17", "qualifiers": {}})).unwrap();
        let query = Some(DerivedQuery { identity, reference: row.inputs[0].clone(), sql });

        let mut budget = OutputBudget::for_replay(&()).unwrap();
        let mut rows = FindingRows::new(&description, row.database.clone(), owner.spec(), &mut budget);
        rows.admit(&row.finding, row.finding.clone(), FindingEvidence { links: links(&row.inputs), query }).unwrap();
        let saved = rows.finish().remove(0);
        assert!(saved.is_valid());
        assert_eq!(saved.inputs, row.inputs);
        assert!(serde_json::to_vec(&saved.finding).unwrap().len() <= MAX_DERIVED_RECORD_BYTES / 2);
        let kept = saved.finding.facts.recorded_statement.as_deref().unwrap();
        assert_eq!((kept.statement.members.len(), kept.statement.work()), (1, whole));
        assert!(kept.statement.is_valid());
        assert!(saved.finding.summary.contains("Only 1 of its 40 IDs is listed here"), "{}", saved.finding.summary);
    }
}
