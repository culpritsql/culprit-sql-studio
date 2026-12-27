use super::*;
use culprit_yugabyte_portable::PROFILE;

fn part(table: &str, partition: PartitionKind, part_of: PartOwner) -> MissingIndexPart {
    MissingIndexPart { schema: "public".into(), table: table.into(), partition, part_of, present: None }
}

fn named(name: &str) -> RelationName {
    RelationName { schema: "public".into(), name: name.into() }
}

fn of_the_index() -> PartOwner {
    PartOwner::Index(named("events_kind"))
}

fn index(listed: Vec<MissingIndexPart>) -> IndexStat {
    let count = u32::try_from(listed.len()).unwrap();
    let mut index: IndexStat = serde_json::from_value(serde_json::json!({
        "schema": "public", "table": "events", "name": "events_kind", "kind": "btree", "columns": ["kind"],
        "include": [], "is_unique": false, "is_primary_key": false, "is_clustered": false, "is_disabled": true
    }))
    .unwrap();
    index.missing_parts = Some(MissingIndexParts { count, listed, ..MissingIndexParts::default() });
    index
}

fn words(index: &IndexStat) -> String {
    how_to_finish(index, index.missing_parts.as_ref())
}

#[test]
fn only_what_stands_after_the_names_is_taken_from_a_definition() {
    let quoted = "CREATE INDEX \"a USING b\" ON ONLY public.\"it\"\" USING c\" USING gin (doc)";
    assert_eq!(after_using(quoted), Some("gin (doc)"));
    assert_eq!(after_using("CREATE INDEX a ON b"), None);
}

#[test]
fn two_partitions_never_get_one_name() {
    let long = |last: &str| part(&format!("{}{last}", "p".repeat(60)), PartitionKind::Table, of_the_index());
    let index = index(vec![long("1"), long("2")]);
    let names = names(&PROFILE, &index.missing_parts.as_ref().unwrap().listed, &index);
    assert!(names[0] != names[1] && names.iter().all(|own| own.name.len() < 64), "{names:?}");
}

/// The words name the first partitions, and say how many there are.
#[test]
fn a_long_list_is_cut_and_counted() {
    let listed = (0..20).map(|nth| part(&format!("p{nth}"), PartitionKind::Table, of_the_index())).collect();
    let mut index = index(listed);
    index.missing_parts.as_mut().unwrap().count = 300;
    let words = words(&index);
    assert!(words.contains("300 partitions") && words.contains("p0, p1, p2, p3, p4 and 295 more"), "{words}");
    assert!(words.contains("the first 20 of them"), "{words}");
}

/// The answer of the read is the type itself. These two are from a PostgreSQL 17.
#[test]
fn the_answer_of_the_server_is_read_as_it_is() {
    let complete = r#"{"count" : 0, "of_a_constraint" : false, "listed" : [], "foreign" : null,
        "attach_again" : {"part" : {"schema" : "public", "name" : "events_3b_u"},
                          "part_of" : {"schema" : "public", "name" : "events_3_u"}}}"#;
    let complete = missing(Some(complete)).unwrap();
    assert_eq!(complete.attach_again.unwrap().part, named("events_3b_u"));

    let answer = r#"{"count" : 2, "of_a_constraint" : false, "listed" : [
        {"schema" : "public", "table" : "events_3", "partition" : "partitioned",
         "part_of" : {"index" : {"schema" : "public", "name" : "events_kind"}}, "present" : null},
        {"schema" : "public", "table" : "events_3a", "partition" : "table", "part_of" : {"listed" : 0},
         "present" : {"name" : "by_kind", "attached" : false, "valid" : true}}],
        "foreign" : {"schema" : "public", "name" : "events_f"}, "attach_again" : null}"#;
    let missing = missing(Some(answer)).unwrap();
    assert_eq!(missing.foreign, Some(named("events_f")));
    assert_eq!(missing.listed[0], part("events_3", PartitionKind::Partitioned, of_the_index()));
    assert_eq!(missing.listed[1].part_of, PartOwner::Listed(0));
    assert!(super::missing(Some("[]")).is_none() && super::missing(None).is_none());
}

/// The archive refuses a whole page of indexes for one value that is too long.
#[test]
fn a_saved_index_keeps_the_partitions_that_there_is_room_for_and_the_count() {
    let long = |nth: usize| part(&format!("{}{nth:02}", "p".repeat(61)), PartitionKind::Table, of_the_index());
    let mut missing = MissingIndexParts { count: 300, listed: (0..20).map(long).collect(), ..Default::default() };
    let saved = |missing: &MissingIndexParts| {
        let value = to_save(&serde_json::to_string(missing).unwrap()).unwrap();
        assert!(value.len() <= MAX_NATIVE_PROPERTY_BYTES, "{}", value.len());
        super::missing(Some(&value)).unwrap()
    };
    let kept = saved(&missing);
    assert!((5..20).contains(&kept.listed.len()) && kept.count == 300, "{}", kept.listed.len());
    assert_eq!(kept.listed, missing.listed[..kept.listed.len()]);
    missing.listed.truncate(2);
    assert_eq!(saved(&missing), missing);
    assert!(to_save("[]").is_none());
}

const PARTS: PartsAdvice =
    PartsAdvice { profile: &PROFILE, table: &culprit_yugabyte_portable::partitioned::PARTITIONED, rebuild: None };

/// Give the family policy the same admitted change that a caller asks the selected engine about.
fn advice(index: &IndexStat) -> ExistingIndexAdvice {
    use culprit_check_kit::{
        engine_policy::{AnalysisPolicies, EngineAnalysisPolicy},
        test_support::ScanFixture,
    };
    const DEFAULT: EngineAnalysisPolicy = EngineAnalysisPolicy::default_for(PROFILE.id);
    static POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
        modify_existing_index: |change| {
            PARTS.complete(change).unwrap_or_else(|| (DEFAULT.modify_existing_index)(change))
        },
        ..DEFAULT
    };
    let fixture = ScanFixture::of(&PROFILE).admit();
    AnalysisPolicies::new([&POLICY]).unwrap().modify_existing_index(
        &fixture.base().fields().server,
        fixture.engine(),
        index,
        &[],
    )
}

fn definition(listed: Vec<MissingIndexPart>) -> IndexStat {
    let mut index = index(listed);
    index.state = Some(IndexState::Incomplete);
    index.definition = Some("CREATE INDEX events_kind ON ONLY public.events USING btree (kind)".into());
    index
}

fn existing(kind: PartitionKind, attached: bool, valid: bool) -> MissingIndexPart {
    let mut part = part("events_2026", kind, of_the_index());
    part.present = Some(culprit_model::PresentIndexPart { name: "by_kind".into(), attached, valid });
    part
}

#[test]
fn the_catalog_bounds_the_named_partitions_starting_with_the_parent() {
    let query = missing_sql();
    assert!(query.contains("row_number() OVER (ORDER BY p.depth, p.partition) - 1 AS nth"));
    assert!(query.contains(&format!("FILTER (WHERE g.nth < {MOST_PARTS})")));
}

#[test]
fn only_an_incomplete_index_gets_a_script_for_its_missing_parts() {
    use culprit_model::AdvicePart;
    let branch = part("events_2026", PartitionKind::Partitioned, of_the_index());
    let leaf = part("january", PartitionKind::Table, PartOwner::Listed(0));
    let mut index = definition(vec![branch, leaf]);
    let script = PARTS.finish(&index, index.missing_parts.as_ref().unwrap(), "17").unwrap();
    let steps = [sql::ON_ONLY, sql::DDL_ON, sql::ATTACH_PARTITION].map(AdvicePart::fragment);
    let writes: Vec<_> = script.parts().iter().filter(|part| steps.contains(part)).collect();
    assert_eq!(writes, [&steps[0], &steps[2], &steps[1], &steps[2]]);
    assert!(matches!(advice(&index), ExistingIndexAdvice::Applicable(fix) if fix.sql.is_some()));
    index.state = Some(IndexState::Invalid);
    assert!(matches!(advice(&index), ExistingIndexAdvice::Refused(_)));
}

#[test]
fn a_failed_attached_build_is_lost_only_when_the_engine_cannot_rebuild_it() {
    let index = definition(vec![existing(PartitionKind::Table, true, false)]);
    let missing = index.missing_parts.as_ref().unwrap();
    assert!(PARTS.lost(&index, missing).unwrap().contains("by_kind"));
    assert!(PARTS.finish(&index, missing, "17").is_none());
    let advice = advice(&index).into_fix();
    assert!(advice.sql.is_none() && advice.summary.contains("failed"), "{:?}", advice.summary);
}

#[test]
fn wait_for_a_leaf_build_but_attach_an_existing_partitioned_index() {
    for (kind, valid, attach) in [
        (PartitionKind::Table, false, false),
        (PartitionKind::Table, true, true),
        (PartitionKind::Partitioned, false, true),
    ] {
        let index = definition(vec![existing(kind, false, valid)]);
        let missing = index.missing_parts.as_ref().unwrap();
        assert_eq!(PARTS.lost(&index, missing), None);
        let script = PARTS.finish(&index, missing, "17");
        assert_eq!(script.is_some(), attach);
        if let Some(script) = script {
            assert!(script.parts().contains(&culprit_model::AdvicePart::fragment(sql::ATTACH_PARTITION)));
        }
    }
}

#[test]
fn a_constraint_an_unnoticed_attachment_and_a_foreign_table_need_different_advice() {
    let mut index = definition(vec![part("events_1", PartitionKind::Table, of_the_index())]);
    assert!(words(&index).contains("Create the index there and attach it"));
    index.missing_parts.as_mut().unwrap().of_a_constraint = true;
    assert!(words(&index).contains("index of a constraint"));
    assert!(advice(&index).into_fix().sql.is_none());

    let mut missing = MissingIndexParts::default();
    assert!(how_to_finish(&index, Some(&missing)).contains("doesn't say which partitions"));
    missing.attach_again =
        Some(culprit_model::AttachedIndexPart { part: named("by_kind"), part_of: named("events_kind") });
    assert!(how_to_finish(&index, Some(&missing)).contains("has all its parts"));
    missing.attach_again = None;
    missing.foreign = Some(named("remote"));
    let foreign = how_to_finish(&index, Some(&missing));
    assert!(
        foreign.contains("remote is a foreign table") && !foreign.contains("doesn't say which partitions"),
        "{foreign}"
    );
}
