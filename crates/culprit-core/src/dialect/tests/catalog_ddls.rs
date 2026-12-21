use super::{ColumnInfo, IndexStat, TableDdlRenderer, TableStat};
use crate::signals::TableStorage;
use culprit_model::engine_access::EngineAccess;
use culprit_yugabyte_knowledge::catalog_scan::{DocdbIndex, DocdbTable};

#[path = "native_definition_pins.rs"]
mod native_definition_pins;

fn base_table(schema: &str, name: &str) -> TableStat {
    TableStat {
        base: culprit_model::catalog::TableStat {
            schema: schema.into(),
            name: name.into(),
            rows: None,
            total_bytes: None,
            data_bytes: None,
            index_bytes: None,
            has_primary_key: true,
            is_heap: None,
            seq_scans: None,
            seq_rows_read: None,
            index_scans: None,
            inserts: None,
            updates: None,
            deletes: None,
            dead_rows: None,
            modifications_since_analyze: None,
            last_vacuum: None,
            last_analyze: None,
            forwarded_records: None,
            xid_age: None,
            forwarded_fetches: None,
            storage: None,
            in_row_bytes: None,
            lob_bytes: None,
            overflow_bytes: None,
            partition_of: None,
            counters_since: None,
            kind: Some("table".into()),
            definition: None,
        },
        mssql: None,
    }
}

#[test]
fn schema_export_keeps_case_distinct_columns_primary_keys_and_references_with_their_own_table() {
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
    let engine = EngineAccess::admitted(crate::test_support::engine(
        &culprit_portable_roster::builtin_roster(),
        &snapshot.server.engine,
    ));
    let mut index = snapshot.indexes[0].clone();
    index.base.is_primary_key = true;
    index.base.definition = None;
    index.base.schema = "public".into();
    snapshot.tables.clear();
    snapshot.columns.clear();
    snapshot.indexes.clear();
    snapshot.foreign_keys.clear();
    for (name, marker) in [("Orders", "wholesale"), ("orders", "retail")] {
        snapshot.tables.push(base_table("public", name));
        let id = format!("{marker}_id");
        snapshot.columns.push(ColumnInfo {
            schema: "public".into(),
            table: name.into(),
            name: id.clone(),
            data_type: "bigint".into(),
            nullable: false,
            generated: false,
            default: None,
            ordinal: 1,
        });
        index.base.table = name.into();
        index.base.columns = vec![id.clone()];
        index.base.name = format!("{marker}_pk");
        snapshot.indexes.push(index.clone());
        snapshot.foreign_keys.push(culprit_model::catalog::ForeignKey {
            schema: "public".into(),
            table: name.into(),
            name: format!("{marker}_fk"),
            columns: vec![id],
            ref_schema: "public".into(),
            ref_table: format!("{marker}_account"),
            ref_columns: vec!["id".into()],
            delete_rule: None,
        });
    }
    let definitions = super::snapshot_table_ddls_for(&snapshot, engine);
    assert_eq!(definitions.len(), 2);
    let profile = engine.profile();
    for (ddl, own, other) in [(&definitions[0], "wholesale", "retail"), (&definitions[1], "retail", "wholesale")] {
        let sql =
            ddl.render_text(culprit_model::AdviceDisclosure::Granted, profile.dialect(), profile.grammar()).unwrap();
        for part in ["id", "pk", "fk", "account"] {
            assert!(sql.contains(&format!("{own}_{part}")), "{sql}");
            assert!(!sql.contains(&format!("{other}_{part}")), "{sql}");
        }
    }
}

#[test]
fn table_ddl_preserves_postgres_identity_generated_sqlite_virtual_and_yugabyte_sharding() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres =
        EngineAccess::admitted(crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES));
    let sqlite =
        EngineAccess::admitted(crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::SQLITE));
    let yugabyte =
        EngineAccess::admitted(crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::YUGABYTE));
    let pg_table = base_table("public", "orders");
    let pg_cols = [
        ColumnInfo {
            schema: "public".into(),
            table: "orders".into(),
            name: "id".into(),
            data_type: "bigint".into(),
            nullable: false,
            generated: true,
            default: None,
            ordinal: 1,
        },
        ColumnInfo {
            schema: "public".into(),
            table: "orders".into(),
            name: "legacy_id".into(),
            data_type: "integer".into(),
            nullable: false,
            generated: true,
            default: Some("nextval('orders_legacy_id_seq'::regclass)".into()),
            ordinal: 2,
        },
        ColumnInfo {
            schema: "public".into(),
            table: "orders".into(),
            name: "gross".into(),
            data_type: "numeric".into(),
            nullable: false,
            generated: true,
            default: Some("subtotal + tax".into()),
            ordinal: 3,
        },
    ];
    let pg_cols = pg_cols.each_ref();
    let render = |engine: EngineAccess, ddl: culprit_model::catalog::TableDdl| {
        let profile = engine.profile();
        ddl.render_text(culprit_model::AdviceDisclosure::Granted, profile.dialect(), profile.grammar()).unwrap()
    };
    let pg_ddl = render(postgres, TableDdlRenderer::new(postgres).render(&pg_table, &pg_cols, &[], &[]));
    assert!(pg_ddl.contains("\"id\" bigint GENERATED BY DEFAULT AS IDENTITY NOT NULL"), "{pg_ddl}");
    assert!(
        pg_ddl.contains("\"legacy_id\" integer NOT NULL DEFAULT nextval('orders_legacy_id_seq'::regclass)"),
        "{pg_ddl}"
    );
    assert!(pg_ddl.contains("\"gross\" numeric GENERATED ALWAYS AS (subtotal + tax) STORED NOT NULL"), "{pg_ddl}");
    assert!(!pg_ddl.contains(" GENERATED NOT NULL"), "{pg_ddl}");

    // Virtual and managed tables never invent ordinary CREATE TABLE DDL.
    let mut virtual_tbl = base_table("main", "search");
    virtual_tbl.kind = Some("virtual".into());
    assert!(
        !render(sqlite, TableDdlRenderer::new(sqlite).render(&virtual_tbl, &[], &[], &[])).contains("CREATE TABLE")
    );
    virtual_tbl.definition = Some("CREATE VIRTUAL TABLE search USING fts5(title)".into());
    assert_eq!(
        render(sqlite, TableDdlRenderer::new(sqlite).render(&virtual_tbl, &[], &[], &[])),
        "CREATE VIRTUAL TABLE search USING fts5(title);"
    );

    for kind in ["hypertable", "timescale-unresolved"] {
        let mut managed = pg_table.clone();
        managed.kind = Some(kind.into());
        let text = render(postgres, TableDdlRenderer::new(postgres).render(&managed, &pg_cols, &[], &[]));
        assert!(!text.contains("CREATE TABLE") && text.contains("TimescaleDB"), "{text}");
    }

    // YugabyteDB preserves HASH groups, explicit ASC/DESC range keys, and refuses unknown DocDB sharding.
    let mut yb_table = base_table("public", "documents");
    yb_table.kind = Some("docdb".into());
    assert!(
        !render(yugabyte, TableDdlRenderer::new(yugabyte).render(&yb_table, &[], &[], &[])).contains("CREATE TABLE")
    );
    yb_table.storage = Some(TableStorage {
        base: culprit_model::catalog::TableStorage {
            hot_updates: None,
            new_page_updates: None,
            fillfactor: None,
            bloat_bytes: None,
            counter_hours: None,
            planner_rows: None,
            options: Vec::new(),
            partition_expiry: None,
        },
        hypertable: None,
        docdb: Some(DocdbTable { tablets: Some(3), hash_key_columns: Some(2), colocated: false, tablegroup: None }),
    });
    let yb_pk = IndexStat {
        base: culprit_model::catalog::IndexStat {
            schema: "public".into(),
            table: "documents".into(),
            name: "documents_pkey".into(),
            kind: "lsm".into(),
            columns: vec!["tenant".into(), "id".into(), "created_at DESC".into()],
            include: Vec::new(),
            filter: None,
            is_unique: true,
            is_primary_key: true,
            is_clustered: false,
            is_disabled: false,
            state: None,
            maintained: None,
            has_statistics: None,
            size_bytes: None,
            reads: None,
            writes: None,
            seeks: None,
            scans: None,
            lookups: None,
            last_read: None,
            definition: None,
            created_at_latest: None,
            partition_of: None,
            opclasses: None,
            counters_since: None,
            filter_facts: None,
        },
        mssql: None,
        contention: None,
        docdb: Some(DocdbIndex { hash_columns: vec!["tenant".into(), "id".into()], tablets: Some(3) }),
    };
    let incomplete_key = IndexStat { docdb: None, ..yb_pk.clone() };
    let missing_key = TableDdlRenderer::new(yugabyte).render(&yb_table, &[], &[&incomplete_key], &[]);
    let [item] = missing_key.items.as_slice() else { panic!("one missing sharding note") };
    assert!(item.sql.is_none());
    assert_eq!(item.note, Some(culprit_model::message!("ui.schema_model.primary_key_sharding_missing")));
    for hashes in [vec!["unrelated", "id"], vec!["id", "tenant"], vec!["tenant"], vec!["tenant", "tenant"]] {
        let mut disputed = yb_pk.clone();
        disputed.docdb.as_mut().unwrap().hash_columns = hashes.into_iter().map(str::to_owned).collect();
        let definition = TableDdlRenderer::new(yugabyte).render(&yb_table, &[], &[&disputed], &[]);
        assert!(definition.items.iter().all(|item| item.sql.is_none()));
        assert_eq!(definition.items[0].note, item.note);
    }
    let generated = ColumnInfo { table: yb_table.name.clone(), ..pg_cols[0].clone() };
    let incomplete_columns = TableDdlRenderer::new(yugabyte).render(&yb_table, &[&generated], &[&incomplete_key], &[]);
    let [item] = incomplete_columns.items.as_slice() else { panic!("one missing generated-column note") };
    assert!(item.sql.is_none());
    assert_eq!(item.note, Some(culprit_model::message!("ui.schema_model.generated_missing")));
    let yb_ddl = render(yugabyte, TableDdlRenderer::new(yugabyte).render(&yb_table, &[], &[&yb_pk], &[]));
    assert!(yb_ddl.contains("PRIMARY KEY ((\"tenant\", \"id\") HASH, \"created_at\" DESC)"), "{yb_ddl}");
    assert!(yb_ddl.contains("SPLIT INTO 3 TABLETS"), "{yb_ddl}");
    // A native definition is untrusted UTF-8. A non-statement must not be sliced
    // inside a multi-byte character while looking for CREATE.
    let mut index = yb_pk;
    index.is_primary_key = false;
    index.definition = Some("CREATEé_private".into());
    let ddl = render(yugabyte, TableDdlRenderer::new(yugabyte).render(&yb_table, &[], &[&index], &[]));
    assert!(!ddl.contains("CREATEé_private"));
}
