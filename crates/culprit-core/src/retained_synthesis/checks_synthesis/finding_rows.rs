//! Bind real stored findings to their originals, up to the size that one saved row may have.
mod tests {
    use crate::analysis::cases::with_its_case;
    use crate::test_support::captures;
    use culprit_check_kit::who;
    use culprit_checks::case::{RowsOfFinding, of_finding};
    use culprit_evidence::original_projection::finding::{FindingLinks, FindingRows};
    use culprit_model::{
        NativeIdentity, NativePlanIdentity, NativeQueryIdentity, TelemetryInterval, WaitClass,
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
        DiagnosticEvidenceRef, NativeRecordIdentity, batch_id,
        derived_diagnosis::{
            DefinedQuery, DerivedDiagnosisDescription, MAX_DERIVED_REFERENCES, MAX_DERIVED_SQL_BYTES,
            participants::{DerivedHistoryMatch, DerivedWhen},
        },
    };
    use std::collections::BTreeMap;

    fn stored() -> (DerivedDiagnosisDescription, culprit_model::Engine, crate::DerivedFinding) {
        let (source, row) = captures::finding();
        let owner = culprit_portable_roster::builtin_roster().require(&source.target.engine()).unwrap();
        let crate::telemetry::SourceObservation::DerivedDiagnosis(description) = source.observation else { panic!() };
        (*description, owner, row)
    }

    fn looked_at() -> DerivedWhen {
        DerivedWhen::look("2030-05-06T07:00:00Z")
    }

    /// Another row of the same capture.
    fn beside(
        row: &DiagnosticEvidenceRef,
        native_key: NativeRecordIdentity,
        record_id: String,
    ) -> DiagnosticEvidenceRef {
        let stream = native_key.stream();
        let batch_id = batch_id(&row.capture.observation_id, stream).unwrap();
        DiagnosticEvidenceRef { stream, native_key, record_id: record_id.into(), batch_id, ..row.clone() }
    }

    fn links(inputs: &[DiagnosticEvidenceRef]) -> FindingLinks {
        FindingLinks::first(inputs.iter().cloned().map(Ok)).unwrap()
    }

    #[test]
    fn finding_identity_requires_equal_originals_and_projections_and_is_kept_once() {
        let (description, owner, row) = stored();
        let mut rows = FindingRows::new(&description, row.database.clone(), owner.spec());
        let (id, case, evidence) = (|| row.identity.clone(), || row.case.clone(), || links(&row.inputs));
        let original = &row.finding;
        rows.admit(original, id(), original.clone(), case(), evidence()).unwrap();
        rows.admit(original, id(), original.clone(), case(), evidence()).unwrap();
        let mut changed = original.clone();
        changed.summary.push_str(" independent claim");
        assert!(rows.admit(&changed, id(), original.clone(), case(), evidence()).is_err());
        assert!(rows.admit(original, id(), changed, case(), evidence()).is_err());
        assert!(!row.inputs.is_empty());
        assert!(rows.admit(original, id(), original.clone(), case(), links(&[])).is_err());
        let mut unsure = case();
        unsure.impact.score += 1.0;
        assert!(rows.admit(original, id(), original.clone(), unsure, evidence()).is_err());
        let mut another = original.clone();
        another.id = culprit_model::FindingId::new(&original.check, "different").unwrap();
        assert!(rows.admit(original, id(), another.clone(), case(), evidence()).is_err());
        // What there is room for is decided later, so another finding is another row.
        rows.admit(&another, id(), another.clone(), case(), evidence()).unwrap();
        assert_eq!(rows.finish().iter().map(|row| &row.finding.id).collect::<Vec<_>>(), [&original.id, &another.id]);
    }

    /// 256 links take most of a saved row. The rest has to be enough for the longest statement that it may hold.
    #[test]
    fn a_long_statement_costs_a_finding_some_links_and_never_the_analysis() {
        let (description, owner, row) = stored();
        let inputs = (0..MAX_DERIVED_REFERENCES as u32 + 44).map(|ordinal| {
            let mut link = row.inputs[0].clone();
            (link.record_id, link.row_ordinal) = (digest(&ordinal.to_be_bytes()).into(), ordinal);
            link
        });
        let inputs = inputs.collect::<Vec<_>>();
        let mut shown = Vec::new();
        for columns in [1, (MAX_DERIVED_SQL_BYTES - 40) / 13] {
            let text = format!("SELECT {}id FROM orders", "orders.note, ".repeat(columns));
            let sql = DefinitionPayload::from_redacted_text(text.clone());
            let identity = serde_json::from_value(serde_json::json!({"query_id": "17", "qualifiers": {}})).unwrap();
            let read = Some(DefinedQuery { identity, reference: row.inputs[0].clone(), sql });
            let mut finding = row.finding.clone();
            finding.subject.kind = culprit_model::finding::SubjectKind::Query;
            let case = of_finding(
                &finding,
                &finding.facts.base,
                RowsOfFinding::of_one(read, None),
                &looked_at(),
                culprit_check_kit::who::MEASURED_STATEMENT,
                &[],
            )
            .unwrap();
            let mut rows = FindingRows::new(&description, row.database.clone(), owner.spec());
            rows.admit(&finding, row.identity.clone(), finding.clone(), case, links(&inputs)).unwrap();
            let saved = rows.finish().remove(0);
            assert!(saved.is_valid());
            assert_eq!(saved.case.first_whole_sql(), Some(text.as_str()));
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
            longest_normal_ms: Some(123_456_789.125),
            failed_calls: Some(9_007_199_254_740.0),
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
                object_lookup: None,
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
        let recorded =
            FindingStatement { statement, shares: vec![], over_day: vec![], call_pattern: None, omitted_plans: 0 };
        row.finding.facts.recorded_statement = Some(Box::new(recorded));
        let sql = DefinitionPayload::from_redacted_text("x".repeat(MAX_DERIVED_SQL_BYTES));
        let identity = serde_json::from_value(serde_json::json!({"query_id": "17", "qualifiers": {}})).unwrap();
        let id = culprit_model::plan::digest(b"definition");
        let definition = beside(&row.inputs[0], NativeRecordIdentity::QueryDefinition(id.clone()), id);
        let text = Some(DefinedQuery { identity, reference: definition, sql });
        let key = NativeRecordIdentity::Runtime(NativeIdentity::new("17-1"));
        let measured = Some(beside(&row.inputs[0], key, culprit_model::plan::digest(b"runtime")));

        let mut rows = FindingRows::new(&description, row.database.clone(), owner.spec());
        let (finding, case) = with_its_case(
            row.finding.clone(),
            RowsOfFinding::of_one(text, measured),
            &looked_at(),
            who::MEASURED_STATEMENT,
            &[],
        )
        .unwrap();
        rows.admit(&row.finding, row.identity.clone(), finding, case, links(&row.inputs)).unwrap();
        let saved = rows.finish().remove(0);
        assert!(saved.is_valid());
        assert_eq!(saved.inputs, row.inputs);
        assert!(saved.finding.facts.recorded_statement.is_none(), "its case has it");
        let known = saved.case.participants.entries[0].statements[0].statement();
        let Some(DerivedHistoryMatch::Recorded { family, .. }) = &known.history else { panic!("{known:?}") };
        assert_eq!((family.members.len(), family.work()), (1, whole));
        assert!(family.is_valid());
        assert!(saved.finding.summary.contains("Only 1 of its 40 IDs is listed here"), "{}", saved.finding.summary);
    }
}
