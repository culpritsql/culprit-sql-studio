use crate::{PARTITIONED_TABLE_KIND, PROFILE};
use culprit_model::{
    AdviceDisclosure, AdviceIndexKeys, AdviceRelation, AdviceSql, NewIndexPart, NewIndexSpec,
    dialect::{NewIndex, Online},
};

fn written(sql: Option<AdviceSql>) -> String {
    let dialect = PROFILE.table_dialect(Some(PARTITIONED_TABLE_KIND));
    sql.unwrap().render(AdviceDisclosure::Granted, dialect, PROFILE.grammar()).unwrap()
}

/// A key without an order would be a hash. Nobody waits for one of these statements, so none has a limit.
#[test]
fn every_part_is_built_on_its_own_and_attached_to_the_one_above_it() {
    let part = |table, kind, below| NewIndexPart { schema: "app", table, kind, name: format!("ix_{table}"), below };
    let index = NewIndexSpec {
        target: AdviceRelation::Qualified { schema: "app", table: "events" },
        unique: false,
        name: "ix_events",
        keys: AdviceIndexKeys::Catalog(&["kind".into()]),
        include: &[],
        filter: None,
        online: Online::Unknown,
        parts: &[part("day_1", Some(PARTITIONED_TABLE_KIND), None), part("day_1a", None, Some(0))],
    };
    let sql = written(PROFILE.table_dialect(Some(PARTITIONED_TABLE_KIND)).create_index_advice(&index));
    assert_eq!(
        sql,
        "CREATE INDEX ix_events ON ONLY app.events (kind ASC);\n\
         CREATE INDEX ix_day_1 ON ONLY app.day_1 (kind ASC);\n\
         -- Attach a part only if its build ended without an error. An attached part can't be dropped or built again on its own.\n\
         ALTER INDEX app.ix_events ATTACH PARTITION app.ix_day_1;\n\
         CREATE INDEX ix_day_1a ON app.day_1a (kind ASC);\n\
         ALTER INDEX app.ix_day_1 ATTACH PARTITION app.ix_day_1a;"
    );
}

#[test]
fn an_index_for_a_statement_leaves_the_partitions_out_too() {
    let index = NewIndex {
        target: "events",
        table_schema: "app",
        name: "ix_events_kind",
        keys: &["kind"],
        online: Online::Unknown,
    };
    let sql = PROFILE.table_dialect(Some(PARTITIONED_TABLE_KIND)).create_index_with_keys(&index).unwrap();
    let (create, rest) = sql.split_once('\n').unwrap();
    assert_eq!(create, "CREATE INDEX ix_events_kind ON ONLY events (kind ASC);");
    assert!(rest.starts_with("-- ") && !rest.contains('\n'), "{rest}");
}

/// The server drops all parts at once and lets others read and write, as with any other index.
#[test]
fn a_drop_is_the_same_as_on_any_other_table() {
    let of = |kind| {
        let dialect = PROFILE.table_dialect(kind);
        (written(dialect.drop_index_advice("app", "events", "by_kind")), dialect.drop_index_warning())
    };
    assert_eq!(of(Some(PARTITIONED_TABLE_KIND)), of(None));
    assert_eq!(of(None).0, "DROP INDEX app.by_kind;");
}
