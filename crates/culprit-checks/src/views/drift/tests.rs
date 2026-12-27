use super::{Drift, DriftInput, DriftKind, DriftPresence, DriftSideId, DriftSnapshot, drift, same_type, server_label};
use crate::{
    indexes::catalog::{KeyLayout, SearchIndex},
    views::comparison::{Catalog, CatalogRows},
};
use culprit_check_kit::{
    index_filter::redact_index_stat,
    test_support::{FixtureScan, ScanFixture, profile::QUALIFIED_PROFILE},
};
use culprit_model::{
    AdviceDisclosure, SuggestedSql,
    catalog::{ConstraintIssue, ConstraintKind, TableStorage},
    coverage::{SourceState, sources},
    redact::HiddenValues,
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

fn side<'a>(scan: &'a FixtureScan, layout: KeyLayout<'a>) -> DriftSnapshot<'a> {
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
            fields.indexes.iter().map(|index| SearchIndex::from_catalog(index, layout)),
            CatalogRows {
                columns: &fields.columns,
                foreign_keys: &fields.foreign_keys,
                constraints: &fields.constraints,
                settings: &fields.settings,
                sources: &fields.sources,
            },
        ),
    }
}

fn compare(a: ScanFixture, b: ScanFixture) -> Drift {
    compare_layouts(a, b, [KeyLayout::Ordered; 2])
}

fn compare_layouts(a: ScanFixture, b: ScanFixture, layouts: [KeyLayout<'_>; 2]) -> Drift {
    let (a, b) = (a.admit(), b.admit());
    let create = |side: DriftSideId, position: usize| {
        let scan = if side == DriftSideId::A { &a } else { &b };
        let index = &scan.base().fields().indexes[position];
        Some(SuggestedSql::engine_statement(format!("CREATE INDEX {} ON {};", index.name, index.table)))
    };
    drift(DriftInput {
        a: &side(&a, layouts[0]),
        b: &side(&b, layouts[1]),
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

/// Both copies show `'?'` and number their hidden values from one, so equal texts can stand for different filters.
#[test]
fn hidden_filters_of_two_shared_reports_are_neither_the_same_nor_changed() {
    let grammar = ScanFixture::healthy().admit().engine().spec().grammar();
    let shared = |connection: &str, name: &str, value: &str| {
        shop(connection).with(|fields| {
            let index = &mut fields.indexes[0];
            (index.name, index.filter) = (name.into(), Some(format!("status = '{value}'")));
            redact_index_stat(index, Vec::new, grammar, &mut HiddenValues::default());
            assert!(index.filter.as_ref().is_some_and(|filter| !filter.contains(value)), "{:?}", index.filter);
        })
    };
    let d = compare(shared("alpha", "ix_status", "open"), shared("prod", "ix_status", "closed"));
    assert!(d.items.is_empty(), "nothing says that it changed: {:?}", d.items);
    let d = compare(shared("alpha", "ix_status", "open"), shared("prod", "ix_other", "closed"));
    let presences: Vec<_> = d.items.iter().map(|item| item.presence).collect();
    assert!(presences.contains(&DriftPresence::OnlyA) && presences.contains(&DriftPresence::OnlyB), "{presences:?}");
    assert!(!presences.contains(&DriftPresence::Renamed), "nothing says that they are the same");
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

/// The items of one comparison, as kind, presence and the last part of the subject.
fn told(drift: &Drift) -> Vec<(DriftKind, DriftPresence, &str)> {
    let last = |subject: &'_ str| subject.rfind('.').map_or(0, |dot| dot + 1);
    drift.items.iter().map(|item| (item.kind, item.presence, &item.subject[last(&item.subject)..])).collect()
}

#[test]
fn a_table_of_one_side_is_described_by_its_own_rows_and_indexes() {
    let more = |connection| {
        shop(connection)
            .table("visits", |table| table.rows = Some(7.0))
            .index("visits", "ix_visits_day", &["day"], |_| {})
            .foreign_key("visits", "customer_id", "customers", |_| {})
            .with(|fields| {
                let visits = fields.tables.last_mut().unwrap();
                visits.storage =
                    Some(TableStorage { options: vec!["trigger=trg_visits:I".into()], ..Default::default() });
                let (schema, table) = (visits.schema.clone(), visits.name.clone());
                fields.constraints.push(ConstraintIssue {
                    schema,
                    table,
                    name: "ck_visits".into(),
                    kind: ConstraintKind::Check,
                    disabled: true,
                    inheritance_child: false,
                });
            })
    };
    let only_a = compare(more("staging"), shop("prod"));
    assert_eq!(told(&only_a), [(DriftKind::Table, DriftPresence::OnlyA, "visits")], "its parts say nothing more");
    assert_eq!((only_a.items[0].a.as_deref(), &only_a.items[0].b), (Some("7 rows, 1 index"), &None));
    assert_eq!(only_a.summary, "1 difference: 1 table.");
    let only_b = compare(shop("staging"), more("prod"));
    assert_eq!(told(&only_b), [(DriftKind::Table, DriftPresence::OnlyB, "visits")]);
    assert_eq!((&only_b.items[0].a, only_b.items[0].b.as_deref()), (&None, Some("7 rows, 1 index")));
}

/// Two indexes are one that changed only when they have one name, and only when both definitions are known.
#[test]
fn an_index_is_changed_replaced_or_not_comparable() {
    let with = |connection, name: &str, column: &str| shop(connection).index("orders", name, &[column], |_| {});
    let replaced = compare(with("staging", "ix_day", "day"), with("prod", "ix_week", "week"));
    assert_eq!(
        told(&replaced),
        [(DriftKind::Index, DriftPresence::OnlyA, "ix_day"), (DriftKind::Index, DriftPresence::OnlyB, "ix_week")]
    );
    let sides = |at: usize| (replaced.items[at].a.as_deref(), replaced.items[at].b.as_deref());
    assert_eq!([sides(0), sides(1)], [(Some("ix_day (day)"), None), (None, Some("ix_week (week)"))]);
    assert_eq!(replaced.summary, "2 differences: 2 indexes.");

    let changed = compare(with("staging", "ix_day", "day"), with("prod", "IX_DAY", "week"));
    assert_eq!(told(&changed), [(DriftKind::Index, DriftPresence::Different, "ix_day")]);

    let hashed = KeyLayout::HashGroup(&[]);
    let unknown = compare_layouts(shop("staging"), shop("prod"), [hashed, KeyLayout::Ordered]);
    assert_eq!(told(&unknown), [], "one side doesn't say how its keys are laid out");
}

#[test]
fn an_index_that_only_changed_its_name_comes_after_the_differences() {
    let with = |connection, renamed: &str| shop(connection).index("orders", renamed, &["day"], |_| {});
    let more = |scan: ScanFixture| scan.index("orders", "ix_zone", &["zone"], |_| {});
    let renamed = (DriftKind::Index, DriftPresence::Renamed, "aa_day");
    let left = compare(more(with("staging", "aa_day")), with("prod", "bb_day"));
    assert_eq!(told(&left), [(DriftKind::Index, DriftPresence::OnlyA, "ix_zone"), renamed]);
    let right = compare(with("staging", "aa_day"), more(with("prod", "bb_day")));
    assert_eq!(told(&right), [(DriftKind::Index, DriftPresence::OnlyB, "ix_zone"), renamed]);
}

#[test]
fn a_definition_says_how_the_index_is_stored() {
    let of = |clustered: bool, primary: bool| {
        let scan = shop("staging").index("orders", "ix_day", &["day"], |index| {
            (index.is_clustered, index.is_primary_key) = (clustered, primary);
        });
        compare(scan, shop("prod")).items[0].a.clone().unwrap()
    };
    assert_eq!(of(false, false), "ix_day (day)");
    assert_eq!(of(true, false), "ix_day (day) CLUSTERED");
    assert_eq!(of(true, true), "ix_day (day) PRIMARY KEY");
}

/// A side that names no delete rule uses the default one.
#[test]
fn a_delete_rule_differs_from_the_default() {
    let with = |connection, rule: Option<&str>| {
        shop(connection).with(|fields| fields.foreign_keys[0].delete_rule = rule.map(str::to_owned))
    };
    let differs = |a, b| compare(with("staging", a), with("prod", b)).items.len();
    assert_eq!((differs(Some("CASCADE"), None), differs(None, Some("CASCADE"))), (1, 1));
    assert_eq!((differs(Some("no action"), None), differs(None, None)), (0, 0));
}

/// What one side couldn't read isn't missing there.
#[test]
fn a_list_that_one_side_did_not_read_is_named_instead_of_compared() {
    let whole = |connection| {
        shop(connection).with(|fields| {
            let storage = TableStorage { options: vec!["trigger=trg_sync:IU".into()], ..Default::default() };
            fields.tables[0].storage = Some(storage);
            fields.constraints.push(ConstraintIssue {
                schema: fields.tables[0].schema.clone(),
                table: fields.tables[0].name.clone(),
                name: "ck_valid_amount".into(),
                kind: ConstraintKind::Check,
                disabled: false,
                inheritance_child: false,
            });
        })
    };
    type Clear = fn(&mut culprit_model::SnapshotBaseFields);
    let lists: [(&'static str, &str, Clear); 7] = [
        (sources::TABLES, "tables and triggers", |fields| fields.tables.clear()),
        (sources::COLUMNS, "columns", |fields| fields.columns.clear()),
        (sources::INDEXES, "indexes", |fields| fields.indexes.clear()),
        (sources::FOREIGN_KEYS, "foreign keys", |fields| fields.foreign_keys.clear()),
        (sources::CONSTRAINTS, "constraints", |fields| fields.constraints.clear()),
        (sources::TRIGGERS, "triggers", |fields| fields.tables[0].storage = None),
        (sources::SETTINGS, "settings", |fields| fields.settings.clear()),
    ];
    for (name, words, clear) in lists {
        let unread = |connection| whole(connection).with(clear).source(name, SourceState::Unavailable);
        for (d, connection) in [
            (compare(whole("staging"), unread("prod")), "prod"),
            (compare(unread("staging"), whole("prod")), "staging"),
        ] {
            assert_eq!(told(&d), [], "{name}");
            let named = format!("Not fully compared: {words}. The scan of {connection} didn't see all of them");
            assert!(d.summary.contains(&named), "{}", d.summary);
            let [reads_less, other] = if connection == "prod" { [&d.b, &d.a] } else { [&d.a, &d.b] };
            assert!(reads_less.unread.iter().any(|list| *list == name) && other.unread.is_empty(), "{:?}", d);
        }
    }
    let without_indexes = |connection| {
        whole(connection).with(|fields| fields.indexes.clear()).source(sources::INDEXES, SourceState::Unavailable)
    };
    let neither = compare(without_indexes("staging"), without_indexes("prod")).summary;
    assert_eq!(neither.matches("Not fully compared: indexes.").count(), 2, "{neither}");
    let cut = |connection, at: usize| {
        let scan = whole(connection).with(|fields| drop(fields.foreign_keys.remove(at)));
        scan.source(sources::FOREIGN_KEYS, SourceState::Partial)
    };
    let both_cut = compare(cut("staging", 0), cut("prod", 1));
    assert_eq!(told(&both_cut), [], "each one ended at its limit, and lacks other keys");
    assert_eq!(both_cut.summary.matches("Not fully compared: foreign keys.").count(), 2, "{}", both_cut.summary);
    let more = compare(shop("staging"), without_indexes("prod").table("visits", |table| table.rows = Some(7.0)));
    let visits = more.items.iter().find(|item| item.subject.ends_with("visits")).unwrap();
    assert_eq!(visits.b.as_deref(), Some("7 rows"), "how many indexes it has isn't known");
}
