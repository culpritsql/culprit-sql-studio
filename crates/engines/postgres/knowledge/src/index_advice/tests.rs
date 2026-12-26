use super::*;
use crate::analysis_policy::ANALYSIS_POLICY;
use culprit_check_kit::{
    IndexTarget,
    engine_policy::AnalysisPolicies,
    test_support::{FixtureScan, ScanFixture},
};
use culprit_model::{
    AdviceDisclosure, AttachedIndexPart, Fix, IndexState, MissingIndexPart, MissingIndexParts, PartOwner,
    PartitionKind, PresentIndexPart, RelationName, ResolvedServer, catalog::IndexStat,
};
use culprit_postgres_portable::PARTITIONED_TABLE_KIND;

const EVENTS_KIND: &str = "CREATE INDEX events_kind ON ONLY public.events USING btree (kind) WHERE (note <> 'x'::text)";
const LIMIT: &str = "SET lock_timeout = '2s';";
const NO_LIMIT: &str = "RESET lock_timeout;";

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
    index.state = Some(IndexState::Incomplete);
    index.missing_parts = Some(MissingIndexParts { count, listed, ..MissingIndexParts::default() });
    index
}

fn on(fixture: ScanFixture) -> FixtureScan {
    fixture.admit().with_policies(AnalysisPolicies::new([&ANALYSIS_POLICY]).unwrap())
}

fn fix(index: &IndexStat) -> Fix {
    let scan = on(ScanFixture::of(&PROFILE));
    let server = ResolvedServer::open(&scan.base().fields().server, scan.engine()).unwrap();
    let advice = modify_existing_index(&ExistingIndexChange::new(server, index, &[]));
    let ExistingIndexAdvice::Applicable(fix) = advice else { panic!("PostgreSQL has a way to make it usable") };
    fix
}

fn statements(index: &IndexStat, disclosure: AdviceDisclosure) -> Vec<String> {
    let Some(sql) = fix(index).sql else { return Vec::new() };
    sql.render(disclosure, PROFILE.dialect(), PROFILE.grammar()).unwrap().lines().map(str::to_owned).collect()
}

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
    assert!(fix(&being_built).summary.contains("by_kind is there, but not valid"), "{}", fix(&being_built).summary);
}

/// "cannot attach index … as a partition of index …: The index belongs to a constraint … but no constraint exists".
#[test]
fn no_statement_is_written_that_the_server_refuses() {
    let mut of_a_key = index(vec![part("events_2", PartitionKind::Table, of_the_index())]);
    of_a_key.missing_parts.as_mut().unwrap().of_a_constraint = true;
    let fix = fix(&of_a_key);
    assert!(fix.sql.is_none() && fix.summary.contains("Add the same constraint there"), "{}", fix.summary);
}

/// A foreign table can't have an index. The other partitions get theirs, and the words say what stays as it is.
#[test]
fn a_foreign_partition_is_told_and_gets_no_statement() {
    let mut index = index(vec![part("events_2", PartitionKind::Table, of_the_index())]);
    index.missing_parts.as_mut().unwrap().foreign = Some(named("events_far"));
    assert_eq!(statements(&index, AdviceDisclosure::Granted).len(), 4);
    let told = fix(&index).summary;
    assert!(told.contains("no valid part of it: events_2.") && told.contains("public.events_far is a foreign table"));

    index.missing_parts = Some(MissingIndexParts { foreign: Some(named("events_far")), ..Default::default() });
    let fix = fix(&index);
    assert!(fix.sql.is_none() && fix.summary.starts_with("public.events_far is a foreign table"), "{}", fix.summary);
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
    let words = fix(&index).summary;
    assert!(words.contains("has all its parts") && !words.contains("no valid part"), "{words}");
}

/// The scan has the partitions, so a new index doesn't wait for the next one. Statements that the server would refuse
/// are for ordinary tables only, and the words say what the others do meanwhile.
#[test]
fn a_new_index_covers_the_partitions_that_the_scan_has() {
    let admitted = on(ScanFixture::of(&PROFILE)
        .table("events", |table| table.kind = Some(PARTITIONED_TABLE_KIND.into()))
        .table("events_1", |table| table.partition_of = Some("app.events".into()))
        .table("orders", |_| {}));
    let base = admitted.base();
    let server = ResolvedServer::open(&base.fields().server, admitted.engine()).unwrap();
    let new = |table: &'static str| {
        let target = IndexTarget::new("app", table, base.table("app", table), base.fields().tables.iter());
        let sql = target.create(server, &["kind".into()], &[], None).unwrap();
        let told = ANALYSIS_POLICY.new_index_cost;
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
