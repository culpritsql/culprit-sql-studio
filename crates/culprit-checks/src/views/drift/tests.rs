use super::{Drift, DriftInput, DriftKind, DriftPresence, DriftSideId, DriftSnapshot, drift, same_type, server_label};
use crate::{
    indexes::catalog::{KeyLayout, SearchIndex},
    views::comparison::Catalog,
};
use culprit_check_kit::test_support::{FixtureScan, ScanFixture, profile::QUALIFIED_PROFILE};
use culprit_model::{
    AdviceDisclosure, SuggestedSql,
    catalog::{ConstraintIssue, ConstraintKind, TableStorage},
};

/// Two tables that reference each other's rows, four indexes and one setting.
fn shop(connection: &str) -> ScanFixture {
    ScanFixture::healthy()
        .with(|fields| fields.connection = connection.into())
        .table("orders", |_| {})
        .table("customers", |_| {})
        .column("orders", "id", "int")
        .column("customers", "id", "int")
        .index("orders", "ix_orders_channel", &["channel"], |_| {})
        .index("orders", "ix_orders_state", &["state"], |_| {})
        .index("customers", "ix_customers_name", &["name"], |_| {})
        .foreign_key("orders", "customer_id", "customers", |_| {})
        .foreign_key("orders", "agent_id", "customers", |_| {})
        .setting("work_mem", "4096")
}

fn side(scan: &FixtureScan) -> DriftSnapshot<'_> {
    let fields = scan.base().fields();
    DriftSnapshot {
        connection: &fields.connection,
        environment: fields.environment,
        engine: &fields.server.engine,
        product: &fields.server.product,
        version: &fields.server.version,
        database: &fields.server.database,
        taken_at: fields.taken_at.as_str(),
        catalog: Catalog::new(
            fields.tables.iter(),
            TableStorage::parsed_options,
            fields.indexes.iter().map(|index| SearchIndex::from_catalog(index, KeyLayout::Ordered)),
        ),
        columns: &fields.columns,
        foreign_keys: &fields.foreign_keys,
        constraints: &fields.constraints,
        settings: &fields.settings,
    }
}

fn compare(a: ScanFixture, b: ScanFixture) -> Drift {
    let (a, b) = (a.admit(), b.admit());
    let create = |side: DriftSideId, position: usize| {
        let scan = if side == DriftSideId::A { &a } else { &b };
        let index = &scan.base().fields().indexes[position];
        Some(SuggestedSql::engine_statement(format!("CREATE INDEX {} ON {};", index.name, index.table)))
    };
    drift(DriftInput {
        a: &side(&a),
        b: &side(&b),
        profiles: (a.engine().spec(), b.engine().spec()),
        non_config_settings: &[],
        create_index_sql: &create,
    })
}

#[test]
fn identical_reports_have_no_drift() {
    let d = compare(shop("alpha"), shop("prod"));
    assert!(d.items.is_empty(), "{:?}", d.items);
    assert_eq!(d.summary, "No differences in tables, columns, indexes or settings.");
}

#[test]
fn finds_missing_renamed_and_changed_indexes_columns_and_settings() {
    let changed = shop("prod").with(|fields| {
        fields.tables.pop();
        fields.indexes.remove(0);
        fields.indexes[0].name = "ix_orders_state_v2".into();
        fields.columns[0].data_type = "bigint".into();
        fields.settings[0].value = "4096-changed".into();
    });
    let d = compare(shop("alpha"), changed);
    let missing = d.items.iter().find(|i| i.kind == DriftKind::Index && i.presence == DriftPresence::OnlyA).unwrap();
    assert!(missing.subject.ends_with("ix_orders_channel"), "{missing:?}");
    assert_eq!(missing.sql_for.as_deref(), Some("prod"));
    let profile = ScanFixture::healthy().admit().engine().spec();
    let sql = missing.sql.as_ref().unwrap();
    let sql = sql.render(AdviceDisclosure::Granted, profile.dialect(), profile.grammar()).unwrap();
    assert!(sql.contains("ix_orders_channel"));
    assert!(missing.title.contains("in alpha that prod lacks"));
    assert!(d.items.iter().any(|i| i.presence == DriftPresence::Renamed && i.title.contains("ix_orders_state")));
    assert!(d.items.iter().any(|i| i.kind == DriftKind::Column && i.title.contains("bigint")));
    assert!(d.items.iter().any(|i| i.kind == DriftKind::Setting));
    assert!(d.items.iter().any(|i| i.kind == DriftKind::Table && i.presence == DriftPresence::OnlyA));
    assert!(d.summary.starts_with(&format!("{} differences", d.items.len() - 1)), "{}", d.summary);
    assert!(d.summary.ends_with("One index only differs by name."), "{}", d.summary);
    assert_eq!(d.items[0].kind, DriftKind::Index, "indexes lead");
}

#[test]
fn different_engines_are_not_compared() {
    let d = compare(shop("alpha"), ScanFixture::of(&QUALIFIED_PROFILE));
    assert_eq!(d.items.len(), 1);
    assert!(d.summary.contains("same engine"));
}

#[test]
fn finds_foreign_key_constraint_and_trigger_drift() {
    let staging = shop("staging").with(|fields| {
        fields.foreign_keys[0].delete_rule = Some("CASCADE".into());
        fields.tables[0].storage =
            Some(TableStorage { options: vec!["trigger=trg_sync:IU".into()], ..Default::default() });
    });
    let prod = shop("prod").with(|fields| {
        fields.foreign_keys[0].delete_rule = Some("NO_ACTION".into());
        fields.foreign_keys.pop();
        fields.constraints.push(ConstraintIssue {
            schema: fields.tables[0].schema.clone(),
            table: fields.tables[0].name.clone(),
            name: "ck_valid_amount".into(),
            kind: ConstraintKind::Check,
            disabled: false,
            inheritance_child: false,
        });
    });
    let d = compare(staging, prod);
    assert!(
        d.items.iter().any(|i| i.title.contains("uses ON DELETE CASCADE in staging and ON DELETE NO_ACTION in prod"))
    );
    assert!(d.items.iter().any(|i| i.title.contains("fk_orders_agent_id") && i.presence == DriftPresence::OnlyA));
    assert!(d.items.iter().any(|i| i.title.contains("trg_sync") && i.presence == DriftPresence::OnlyA));
    assert!(d.items.iter().any(|i| i.title.contains("ck_valid_amount") && i.presence == DriftPresence::Different));
}

#[test]
fn integer_display_widths_compare_equal_while_tinyint_width_is_preserved() {
    assert!(same_type("int", "int(11)"));
    assert!(same_type("bigint unsigned", "bigint(20) unsigned"));
    assert!(!same_type("tinyint(1)", "tinyint(4)"));
    assert!(!same_type("int", "bigint"));
    assert!(same_type("VARCHAR(20)", "varchar(20)"));
}

#[test]
fn server_label_avoids_repeating_product_version() {
    assert_eq!(server_label("Engine 18.6", "18.6 (Linux)"), "Engine 18.6 (Linux)");
    assert_eq!(server_label("Engine 8.4.3", "8.4.3"), "Engine 8.4.3");
    assert_eq!(server_label("Engine 2022", "16.0.4295.3"), "Engine 2022 16.0.4295.3");
}
