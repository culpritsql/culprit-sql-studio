use super::*;
use culprit_check_kit::{IndexTarget, test_support::ScanFixture};
use culprit_model::{AdviceDisclosure, AttachedIndexPart, PresentIndexPart, ResolvedServer};
use culprit_postgres_portable::PARTITIONED_TABLE_KIND;

const EVENTS_KIND: &str = "CREATE INDEX events_kind ON ONLY public.events USING btree (kind) WHERE (note <> 'x'::text)";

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
        "include": [], "is_unique": false, "is_primary_key": false, "is_clustered": false, "is_disabled": true,
        "definition": EVENTS_KIND
    }))
    .unwrap();
    index.missing_parts = Some(MissingIndexParts { count, listed, ..MissingIndexParts::default() });
    index
}

fn sql(index: &IndexStat) -> Option<AdviceSql> {
    finish(index, index.missing_parts.as_ref().unwrap(), "17.2")
}

fn words(index: &IndexStat) -> String {
    how_to_finish(index, index.missing_parts.as_ref())
}

fn statements(index: &IndexStat, disclosure: AdviceDisclosure) -> Vec<String> {
    let Some(sql) = sql(index) else { return Vec::new() };
    sql.render(disclosure, PROFILE.dialect(), PROFILE.grammar()).unwrap().lines().map(str::to_owned).collect()
}

const LIMIT: &str = "SET lock_timeout = '2s';";
const NO_LIMIT: &str = "RESET lock_timeout;";

/// `ON ONLY` leaves the partitions to the reader, who builds each part without blocking the writes. The part of a
/// partition that is partitioned itself comes before the parts below it, because those are attached to it. An attach
/// waits for everybody who reads the partition, and others wait behind it, so it gives up soon.
#[test]
fn every_partition_gets_its_part_and_the_parts_below_it_belong_to_that() {
    let index = index(vec![
        part("events_2", PartitionKind::Table, of_the_index()),
        part("events_3", PartitionKind::Partitioned, of_the_index()),
        part("Events 3a", PartitionKind::Table, PartOwner::Listed(1)),
    ]);
    let tail = "USING btree (kind) WHERE (note <> 'x'::text);";
    assert_eq!(
        statements(&index, AdviceDisclosure::Granted),
        [
            format!("CREATE INDEX CONCURRENTLY ix_events_2_kind ON public.events_2 {tail}"),
            LIMIT.into(),
            "ALTER INDEX public.events_kind ATTACH PARTITION public.ix_events_2_kind;".into(),
            format!("CREATE INDEX ix_events_3_kind ON ONLY public.events_3 {tail}"),
            "ALTER INDEX public.events_kind ATTACH PARTITION public.ix_events_3_kind;".into(),
            NO_LIMIT.into(),
            format!("CREATE INDEX CONCURRENTLY ix_events3a_kind ON public.\"Events 3a\" {tail}"),
            LIMIT.into(),
            "ALTER INDEX public.ix_events_3_kind ATTACH PARTITION public.ix_events3a_kind;".into(),
            NO_LIMIT.into(),
        ]
    );
    let masked = statements(&index, AdviceDisclosure::Redacted).join("\n");
    assert!(!masked.contains("'x'") && masked.contains("USING btree (kind) WHERE (note"), "{masked}");
}

/// Nobody builds a second index where one fits already.
#[test]
fn a_partition_that_has_an_index_for_it_only_needs_the_missing_step() {
    let has = |attached, valid| {
        let mut missing = part("events_2", PartitionKind::Table, of_the_index());
        missing.present = Some(PresentIndexPart { name: "by_kind".into(), attached, valid });
        index(vec![missing])
    };
    let attach = "ALTER INDEX public.events_kind ATTACH PARTITION public.by_kind;";
    assert_eq!(statements(&has(false, true), AdviceDisclosure::Granted), [LIMIT, attach, NO_LIMIT]);
    assert_eq!(
        statements(&has(true, false), AdviceDisclosure::Granted),
        ["REINDEX INDEX CONCURRENTLY public.by_kind;", LIMIT, attach, NO_LIMIT]
    );
    let being_built = has(false, false);
    assert!(statements(&being_built, AdviceDisclosure::Granted).is_empty());
    assert!(words(&being_built).contains("by_kind is there, but not valid"), "{}", words(&being_built));
}

/// "cannot attach index … as a partition of index …: The index belongs to a constraint … but no constraint exists".
#[test]
fn no_statement_is_written_that_the_server_refuses() {
    let mut of_a_key = index(vec![part("events_2", PartitionKind::Table, of_the_index())]);
    of_a_key.missing_parts.as_mut().unwrap().of_a_constraint = true;
    let words = words(&of_a_key);
    assert!(sql(&of_a_key).is_none() && words.contains("Add the same constraint there"), "{words}");
}

/// A foreign table can't have an index. The other partitions get theirs, and the words say what stays as it is.
#[test]
fn a_foreign_partition_is_told_and_gets_no_statement() {
    let mut index = index(vec![part("events_2", PartitionKind::Table, of_the_index())]);
    index.missing_parts.as_mut().unwrap().foreign = Some(named("events_far"));
    assert_eq!(statements(&index, AdviceDisclosure::Granted).len(), 4);
    let told = words(&index);
    assert!(told.contains("no valid part of it: events_2.") && told.contains("public.events_far is a foreign table"));

    index.missing_parts = Some(MissingIndexParts { foreign: Some(named("events_far")), ..Default::default() });
    let told = words(&index);
    assert!(sql(&index).is_none() && told.starts_with("public.events_far is a foreign table"), "{told}");
}

/// The server looks at the parts only when one is attached. So a part that was invalid and is built again doesn't help
/// until somebody attaches it, or any other, once more.
#[test]
fn an_index_with_all_its_parts_only_needs_one_attached_again() {
    let mut index = index(Vec::new());
    let again = AttachedIndexPart { part: named("events_3b_kind"), part_of: named("events_3_kind") };
    index.missing_parts.as_mut().unwrap().attach_again = Some(again);
    let attach = "ALTER INDEX public.events_3_kind ATTACH PARTITION public.events_3b_kind;";
    assert_eq!(statements(&index, AdviceDisclosure::Granted), [LIMIT, attach, NO_LIMIT]);
    let words = words(&index);
    assert!(words.contains("has all its parts") && !words.contains("no valid part"), "{words}");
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
    let names = names(&index.missing_parts.as_ref().unwrap().listed, &index);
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

/// The scan has the partitions, so a new index doesn't wait for the next one. Statements that the server would refuse
/// are for ordinary tables only, and the words say what the others do meanwhile.
#[test]
fn a_new_index_covers_the_partitions_that_the_scan_has() {
    let admitted = ScanFixture::of(&PROFILE)
        .table("events", |table| table.kind = Some(PARTITIONED_TABLE_KIND.into()))
        .table("events_1", |table| table.partition_of = Some("app.events".into()))
        .table("orders", |_| {})
        .admit();
    let base = admitted.base();
    let server = ResolvedServer::open(&base.fields().server, admitted.engine()).unwrap();
    let new = |table: &'static str| {
        let target = IndexTarget::new("app", table, base.table("app", table), base.fields().tables.iter());
        let sql = target.create(server, &["kind".into()], &[], None).unwrap();
        let told = crate::analysis_policy::ANALYSIS_POLICY.new_index_cost;
        let dialect = PROFILE.table_dialect(target.kind);
        (sql.render(AdviceDisclosure::Granted, dialect, PROFILE.grammar()).unwrap(), told(target.kind))
    };
    let (sql, told) = new("events");
    assert_eq!(
        sql.lines().collect::<Vec<_>>(),
        [
            LIMIT,
            "CREATE INDEX ix_events_kind ON ONLY app.events (kind);",
            NO_LIMIT,
            "CREATE INDEX CONCURRENTLY ix_events_1_kind ON app.events_1 (kind);",
            LIMIT,
            "ALTER INDEX app.ix_events_kind ATTACH PARTITION app.ix_events_1_kind;",
            NO_LIMIT,
        ]
    );
    assert!(told.is_some());
    let (sql, told) = new("orders");
    assert!(sql.starts_with("CREATE INDEX CONCURRENTLY") && !sql.contains("lock_timeout") && told.is_none(), "{sql}");
}
