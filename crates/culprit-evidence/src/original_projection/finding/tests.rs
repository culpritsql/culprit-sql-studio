use super::{FindingEvidence, FindingLinks, MAX_DERIVED_REFERENCES};
use crate::original_projection::tests::receipt;
use culprit_model::{
    NativeQueryIdentity,
    identity::NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    serialization::json_size,
    workload::family::{FamilyBasis, FamilyMember, StatementFamily, StatementId},
};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream, batch_id,
    derived_diagnosis::DefinedQuery,
};
use std::{cmp::Reverse, collections::BTreeMap};

const MAX: u32 = MAX_DERIVED_REFERENCES as u32;

fn link(ordinal: u32) -> DiagnosticEvidenceRef {
    let capture = receipt("orders", "owner", "1", "1");
    DiagnosticEvidenceRef {
        origin: Default::default(),
        batch_id: batch_id("orders", TelemetryStream::QueryRuntime).unwrap(),
        capture: capture.capture,
        manifest_sha256: capture.manifest_sha256,
        source_scope_id: capture.source_scope_id,
        stream: TelemetryStream::QueryRuntime,
        native_key: NativeRecordIdentity::Runtime(NativeIdentity::new(format!("{ordinal:04}"))),
        record_id: digest(&ordinal.to_be_bytes()).into(),
        payload_sha256: digest(b"payload").into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: ordinal,
    }
}

fn choose<Rank: Ord>(candidates: impl IntoIterator<Item = (u32, Rank)>) -> FindingLinks {
    FindingLinks::choose(candidates.into_iter().collect::<BTreeMap<_, _>>(), |ordinal| Ok(link(ordinal))).unwrap()
}

/// The rows that a reader sees, and how many the finding says are missing.
fn seen(links: FindingLinks) -> (Vec<u32>, Option<u32>) {
    let (inputs, unlinked) = links.finish();
    assert!(culprit_protocol::derived_diagnosis::validation::valid_receipts(&inputs));
    (inputs.iter().map(|link| link.row_ordinal).collect(), unlinked.map(u32::from))
}

#[test]
fn a_finding_links_up_to_256_rows_and_counts_the_others() {
    let all = (0..MAX).collect::<Vec<_>>();
    assert_eq!(seen(choose(all.iter().rev().map(|&row| (row, ())))), (all.clone(), None));
    assert_eq!(seen(choose((0..=MAX).map(|row| (row, ())))), (all.clone(), Some(1)));
    let twice = (0..MAX + 44).chain([0, 1]).map(|row| Ok(link(row)));
    assert_eq!(seen(FindingLinks::first(twice).unwrap()), (all.clone(), Some(44)), "a repeated row counts once");
    let twice = (0..MAX).chain([0]).map(|row| Ok(link(row)));
    assert_eq!(seen(FindingLinks::first(twice).unwrap()), (all, None));
}

#[test]
fn the_costliest_rows_are_linked_and_a_reader_sees_them_in_their_own_order() {
    let cost = |row: u32| (!row.is_multiple_of(100)).then_some(row);
    let (rows, unlinked) = seen(choose((0..MAX + 44).map(|row| (row, Reverse(cost(row))))));
    // The three rows without a known cost go first, and then the 41 cheapest ones.
    assert_eq!(unlinked, Some(44));
    assert_eq!(rows, (0..MAX + 44).filter(|row| *row > 41 && row % 100 != 0).collect::<Vec<_>>());
}

#[test]
fn the_rows_of_named_objects_get_their_links_before_any_measured_row() {
    let measured = || choose((0..MAX).map(|row| (row, Reverse(row))));
    let objects = || choose((1000..1003).map(|row| (row, ())));
    let expected = (3..MAX).chain(1000..1003).collect::<Vec<_>>();
    assert_eq!(seen(measured().with_objects(objects())), (expected, Some(3)));
    assert_eq!(seen(measured().with_objects(FindingLinks::default())), seen(measured()));
    assert_eq!(seen(FindingLinks::default().with_objects(objects())), seen(objects()));
    let many = choose((1000..1000 + MAX + 5).map(|row| (row, ())));
    assert_eq!(seen(measured().with_objects(many)), ((1000..1000 + MAX).collect(), Some(MAX + 5)));
}

#[test]
fn a_record_without_room_for_every_link_keeps_the_most_important_ones() {
    let bytes = json_size(&link(0), usize::MAX).unwrap() + 1;
    let rest = |room| {
        let mut links = choose((0..4).map(|row| (row, Reverse(row))));
        links.fit(room);
        seen(links)
    };
    assert_eq!(rest(4 * bytes), (vec![0, 1, 2, 3], None));
    assert_eq!(rest(4 * bytes - 1), (vec![1, 2, 3], Some(1)));
    assert_eq!(rest(bytes), (vec![3], Some(3)));
    assert_eq!(rest(0), (vec![], Some(4)));
}

#[test]
fn a_finding_has_the_text_of_the_costliest_query_that_was_read() {
    let query = |id: &str| NativeQueryIdentity { query_id: id.into(), qualifiers: BTreeMap::new() };
    let unread = || DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotInTime };
    let text = |text: &str| DefinitionPayload::from_redacted_text(text.into());
    let read = [("9", text("other")), ("3", text("third")), ("1", unread()), ("2", text("second"))];
    let definitions = read.map(|(id, sql)| DefinedQuery { identity: query(id), reference: link(0), sql });
    let named = |members: &[&str]| {
        let member = |id: &&str| FamilyMember {
            query: query(id),
            object: None,
            object_lookup: None,
            plans: vec![],
            periods: vec![],
        };
        let statement = StatementFamily {
            id: StatementId::HashOnly { hash: "0A".into(), schema: None },
            basis: FamilyBasis::QueryHashOnly,
            text_digest: None,
            differs_in: Default::default(),
            also_in_callers: false,
            members: members.iter().map(member).collect(),
            omitted: None,
        };
        let mut found = FindingEvidence::of_rows(FindingLinks::default());
        found.text = Some(definitions[0].clone());
        found.name(&statement, definitions.iter());
        found.text.map(|text| text.identity.query_id).unwrap()
    };
    assert_eq!([named(&["1", "2", "3"]), named(&["3", "2", "1"])], ["2", "3"]);
    assert_eq!(named(&["1", "4"]), "9", "it keeps the text that it had");
}

#[test]
fn the_query_and_its_native_identity_select_their_own_text_and_receipts() {
    use super::{OperationalEvidence, QueryRef, StatementEvidence, StatementRow};
    use crate::original_projection::tests::{captured, fixture};

    let native = |partition: &str| NativeQueryIdentity {
        query_id: "42".into(),
        qualifiers: BTreeMap::from([("schema".into(), partition.into())]),
    };
    let named = |id: &str| QueryRef { id: id.into(), plan_node: None, note: None };
    let select = DefinitionPayload::from_redacted_text("select price from orders".into());
    let store = fixture(1);
    let primary = captured(&store, 0);
    let mut origin = OperationalEvidence::bind(&primary);
    origin.record_statements(vec![StatementRow {
        id: "active".into(),
        identity: native("shop"),
        sql: select.clone(),
        row: 0,
    }]);
    let definition = origin.text_of(&primary, &[named("active")]).unwrap().unwrap();
    assert_eq!(definition.sql, select);
    assert_eq!(definition.reference, primary.reference(0).unwrap());
    assert!(origin.text_of(&primary, &[named("different")]).unwrap().is_none());
    assert!(origin.text_of(&primary, &[named("active"), named("different")]).unwrap().is_none());
    let mut statements = StatementEvidence::default();
    statements.record("active".into(), definition.clone(), link(9), None).unwrap();
    assert_eq!(statements.definition(&native("shop")), Some(&definition.reference));
    assert!(statements.definition(&native("other")).is_none());
}

#[test]
fn a_finding_links_only_rows_about_its_subject_or_judged_by_its_check() {
    use crate::original_projection::tests::{captured, fixture};
    let store = fixture(1);
    let original = captured(&store, 0);
    let mut evidence = super::OperationalEvidence::bind(&original);
    for (name, check, position) in [("orders", "scan", 1), ("customers", "scan", 2), ("orders", "lock", 3)] {
        evidence.record_subject(name.into(), position);
        evidence.record_check(check, position);
    }
    assert!(evidence.rows_about("orders").eq([1, 3]));
    assert!(evidence.rows_judged_by("scan").eq([1, 2]));
    assert_eq!(evidence.rows_about("unknown").count(), 0);
    assert_eq!(evidence.rows_judged_by("unknown").count(), 0);
}
