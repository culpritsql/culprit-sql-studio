//! Which foreign keys need an index, what their column types say, and which statements the missing index slows.
use super::*;
use crate::tests::{admitted_catalog, writing::WRITES_INDEXES};
use culprit_check_kit::{
    engine_policy::EngineAnalysisPolicy,
    test_support::{
        ScanFixture, findings_prepared, plan_of,
        profile::{ID, PROFILE, base_grammar, capabilities},
        run, step,
    },
};
use culprit_model::{
    GrammarProfile, Profile, UuidStorage,
    finding::Finding,
    plan::{INDEX_KEEPS_AT_MOST, NodeKind, PlanAutomaticIndex, PlanNode},
    profile::{CapabilityProfile, PlanProfile},
};

const NATIVE_UUIDS: CapabilityProfile = CapabilityProfile {
    uuid_storage: Some(UuidStorage {
        data_type: "uuid",
        cost: culprit_model::catalog_key!("check.unindexed_fk.fix_cost.uuid_text"),
    }),
    tracks_heap_hot_updates: true,
    ..capabilities(false)
};
static ANY_CASE_GRAMMAR: GrammarProfile =
    GrammarProfile { catalog_identifier_case_may_be_ambiguous: true, ..base_grammar() };
static NATIVE: Profile = Profile { capabilities: &NATIVE_UUIDS, ..PROFILE };
static ANY_CASE: Profile = Profile { grammar: &ANY_CASE_GRAMMAR, ..NATIVE };
static UNBOUNDED: Profile =
    Profile { capabilities: &CapabilityProfile { enforces_integer_column_bounds: false, ..NATIVE_UUIDS }, ..PROFILE };
static SHOWS_FILTERS: Profile =
    Profile { plan: &PlanProfile { plan_omits_filter_predicates: false, ..*PROFILE.plan }, ..PROFILE };

fn key(columns: &[&str]) -> ForeignKey {
    ForeignKey {
        schema: "app".into(),
        table: "orders".into(),
        name: format!("fk_{}", columns.join("_")),
        columns: columns.iter().map(|&column| column.into()).collect(),
        ref_schema: "app".into(),
        ref_table: "customers".into(),
        ref_columns: columns.iter().map(|_| "id".into()).collect(),
        delete_rule: None,
    }
}

fn found(scan: ScanFixture) -> Vec<Finding> {
    findings_prepared(&scan.admit(), |fixture| {
        let catalog = admitted_catalog(fixture, 10.0);
        run(fixture, &ForeignKeyCheck::bind(catalog, |_| true, fixture.plans(), fixture.policies()))
    })
}

fn ids(scan: ScanFixture) -> Vec<String> {
    found(scan).iter().map(|finding| finding.id.as_str().trim_start_matches("unindexed-fk:").to_owned()).collect()
}

/// `orders.customer_id` references a table of a million customers that changes in unknown ways.
fn orders(profile: &'static Profile, rows: f64) -> ScanFixture {
    ScanFixture::of(profile)
        .table("customers", |table| {
            table.rows = Some(1_000_000.0);
            table.deletes = None;
        })
        .table("orders", |table| table.rows = Some(rows))
        .foreign_key("orders", "customer_id", "customers", |_| {})
}

#[test]
fn only_an_unindexed_key_needs_the_size_of_its_table() {
    let key = |table: &str| ForeignKey {
        schema: "app".into(),
        table: table.into(),
        name: format!("fk_{table}"),
        columns: vec!["order_id".into()],
        ref_schema: "app".into(),
        ref_table: "orders".into(),
        ref_columns: vec!["id".into()],
        delete_rule: None,
    };
    let sized = |table: &str, indexed: bool| {
        unindexed_keys_are_sized(
            [key(table)].iter(),
            |key| match key.table.as_str() {
                "empty" => Some((false, Some(0.0))),
                "uncounted" => Some((false, None)),
                "uncounted_partition" => Some((true, None)),
                _ => None,
            },
            |_| indexed,
        )
    };
    for table in ["empty", "uncounted_partition"] {
        assert!(sized(table, false), "{table}");
    }
    for table in ["uncounted", "not_in_the_catalog"] {
        assert!(sized(table, true), "{table}");
        assert!(!sized(table, false), "{table}");
    }
}

/// The keys of the largest tables are listed, and as many wrong types. The others keep their IDs, so nobody takes them for
/// fixed.
#[test]
fn a_schema_that_never_indexed_its_keys_lists_twenty_of_them_and_not_hundreds() {
    let scan = (0..22).fold(
        ScanFixture::of(&PROFILE).table("customers", |_| {}).column("customers", "id", "bigint"),
        |scan, at| {
            let table = format!("t{at:02}");
            scan.table(&table, |table| table.rows = Some(20_000.0 * f64::from(at + 1)))
                .column(&table, "customer_id", "int")
                .foreign_key(&table, "customer_id", "customers", |_| {})
        },
    );
    let fixture = scan.admit();
    let check = ForeignKeyCheck::bind(admitted_catalog(&fixture, 10.0), |_| true, fixture.plans(), fixture.policies());
    let found = culprit_check_kit::Check::run(&check, &fixture.scan()).unwrap();
    let mut left: Vec<_> = found.unlisted.into_iter().map(culprit_model::FindingId::into_string).collect();
    left.sort();
    assert_eq!(found.listed.len(), 40);
    let smallest = ["", "type-mismatch:"].map(|kind| ["t00", "t01"].map(|table| (kind, table)));
    let smallest =
        smallest.concat().into_iter().map(|(kind, table)| format!("unindexed-fk:{kind}app.{table}(customer_id)"));
    assert_eq!(left, smallest.collect::<Vec<_>>());
}

/// Two catalog tables with one name can't say which of them a key belongs to.
#[test]
fn a_key_needs_one_table_at_each_end() {
    let with = |other: &str| ids(orders(&PROFILE, 10_000.0).table(other, |_| {}));
    assert_eq!(with("invoices"), ["app.orders(customer_id)"]);
    assert_eq!(with("Orders"), [""; 0]);
    assert_eq!(with("Customers"), [""; 0]);
}

#[test]
fn key_types_are_compared_by_what_they_hold() {
    let canonical = |raw: &str| canonical_fk_type(&PROFILE, raw);
    for (raw, expected) in [
        ("varchar(50)", "varchar"),
        (" VARCHAR(100) ", "varchar"),
        ("numeric(12,2)", "numeric"),
        ("int(11)", "int"),
        ("serial", "int"),
        ("int(11) unsigned", "int unsigned"),
        ("int signed zerofill", "int"),
        ("text collate nocase", "varchar collate nocase"),
        ("char(3) character set latin1", "varchar charset latin1"),
        ("char(3) charset latin1 collate latin1_bin", "varchar charset latin1 collate latin1_bin"),
        ("nvarchar(20)", "nvarchar"),
        // Words that only look like the start of a clause stay part of the type.
        ("text collate", "text collate"),
        ("text charset", "text charset"),
        ("text character set", "text character set"),
        ("text character utf8 set", "text character utf8 set"),
    ] {
        assert_eq!(canonical(raw).as_deref(), Some(expected), "{raw}");
    }
    assert_eq!(canonical("  "), None);
    assert_eq!(canonical("unsigned"), None);
}

/// An indexed key, so that only the types of its columns can be reported.
fn typed(profile: &'static Profile, child: &str, parent: &str) -> ScanFixture {
    orders(profile, 1_000.0)
        .index("orders", "ix_customer", &["customer_id"], |_| {})
        .column("orders", "customer_id", child)
        .column("customers", "id", parent)
}

#[test]
fn a_key_is_reported_when_its_columns_have_different_types() {
    assert_eq!(ids(typed(&PROFILE, "int", "integer")), [""; 0]);
    assert_eq!(ids(typed(&PROFILE, "int", "bigint")), ["type-mismatch:app.orders(customer_id)"]);
    assert_eq!(ids(typed(&PROFILE, " ", "bigint")), [""; 0], "no type was read");
    assert_eq!(ids(typed(&PROFILE, "int", " ")), [""; 0], "no type was read");
    let partition =
        typed(&PROFILE, "int", "bigint").with(|fields| fields.tables[1].partition_of = Some("app.all_orders".into()));
    assert_eq!(ids(partition), [""; 0], "a partition is judged through its parent");
    let unread = typed(&PROFILE, "int", "bigint").with(|fields| fields.columns.clear());
    assert_eq!(ids(unread), [""; 0]);
}

/// A column with the same name elsewhere is another column, and two that can't be told apart are no evidence.
#[test]
fn a_key_type_is_read_from_the_one_column_it_names() {
    let decoys = |scan: ScanFixture| {
        scan.column("orders", "note", "text")
            .column("invoices", "customer_id", "text")
            .column("customers", "name", "text")
            .with(|fields| {
                let mut other = fields.columns[0].clone();
                other.schema = "archive".into();
                fields.columns.push(other);
                let mut other = fields.columns[1].clone();
                other.schema = "archive".into();
                fields.columns.push(other);
            })
    };
    let mismatch = ["type-mismatch:app.orders(customer_id)"];
    assert_eq!(ids(decoys(typed(&PROFILE, "int", "bigint"))), mismatch);
    assert_eq!(ids(decoys(typed(&ANY_CASE, "int", "bigint"))), mismatch);
    for (profile, reported) in [(&PROFILE, 1), (&ANY_CASE, 0)] {
        let twice = typed(profile, "int", "bigint").column("orders", "Customer_ID", "int");
        assert_eq!(ids(twice).len(), reported);
        let spelled = typed(profile, "int", "bigint").with(|fields| fields.columns[0].table = "Orders".into());
        assert_eq!(ids(spelled).len(), 1 - reported);
    }
}

#[test]
fn a_column_with_the_wrong_type_is_reported_once_however_many_keys_use_it() {
    let two_keys = |second: &'static str| {
        typed(&PROFILE, "int", "bigint")
            .column("orders", second, "int")
            .index("orders", "ix_second", &[second], |_| {})
            .foreign_key("orders", second, "customers", |key| key.name = "fk_second".into())
    };
    assert_eq!(ids(two_keys("customer_id_2")).len(), 2);
    assert_eq!(ids(two_keys("Customer_ID")).len(), 2, "names that differ in case are two columns here");
    let one_column = typed(&PROFILE, "int", "bigint")
        .foreign_key("orders", "customer_id", "customers", |key| key.name = "fk_second".into());
    assert_eq!(ids(one_column).len(), 1);
    let two_tables = typed(&PROFILE, "int", "bigint")
        .table("invoices", |_| {})
        .column("invoices", "customer_id", "int")
        .index("invoices", "ix_invoice_customer", &["customer_id"], |_| {})
        .foreign_key("invoices", "customer_id", "customers", |_| {});
    assert_eq!(ids(two_tables).len(), 2);
}

#[test]
fn a_text_column_holds_uuids_when_its_name_or_default_says_so() {
    let column = |data_type: &str, name: &str, default: Option<&str>| ColumnInfo {
        schema: "app".into(),
        table: "orders".into(),
        name: name.into(),
        data_type: data_type.into(),
        nullable: false,
        default: default.map(Into::into),
        generated: false,
        ordinal: 1,
    };
    for name in ["uuid", "order_uuid", "guid", "order_guid", " Order_GUID "] {
        assert!(is_uuid_text_column(&column("varchar(36)", name, None)), "{name}");
        assert!(is_uuid_text_column(&column("text", name, None)), "{name}");
        assert!(!is_uuid_text_column(&column("varchar(40)", name, None)), "{name}");
    }
    for default in ["gen_random_uuid()", "(NEWID())"] {
        assert!(is_uuid_text_column(&column("CHAR(36)", "id", Some(default))), "{default}");
        // Free text with a generated default can hold more than the generated value.
        assert!(!is_uuid_text_column(&column("text", "id", Some(default))), "{default}");
    }
    assert!(!is_uuid_text_column(&column("char(36)", "id", None)));
    assert!(!is_uuid_text_column(&column("char(36)", "id", Some("'none'"))));
    assert!(!is_uuid_text_column(&column("uuid", "uuid", None)));
}

fn documents(profile: &'static Profile, rows: f64) -> ScanFixture {
    ScanFixture::of(profile)
        .table("documents", |table| table.rows = Some(rows))
        .column("documents", "uuid", "varchar(36)")
        .index("documents", "ix_uuid", &["uuid"], |_| {})
}

#[test]
fn uuids_kept_as_text_are_reported_on_large_tables_where_a_key_or_index_repeats_them() {
    let reported = ["uuid-text:app.documents(uuid)"];
    assert_eq!(ids(documents(&NATIVE, 100_000.0)), reported);
    assert_eq!(ids(documents(&NATIVE, 99_999.0)), [""; 0]);
    assert_eq!(ids(documents(&PROFILE, 100_000.0)), [""; 0], "an engine without a type of its own for them");
    assert_eq!(ids(documents(&UNBOUNDED, 100_000.0)), [""; 0], "an engine whose column types bind nothing");

    let unused = documents(&NATIVE, 100_000.0).with(|fields| fields.indexes.clear());
    assert_eq!(ids(unused.clone()), [""; 0]);
    let referencing = |table: &str, column: &str| {
        let own = |scan: ScanFixture| {
            if table == "documents" { scan } else { scan.table(table, |_| {}) }
        };
        let scan = own(unused.clone()).table("batches", |_| {}).foreign_key(table, column, "batches", |_| {});
        // The key has no index either, which is another check's finding.
        ids(scan).into_iter().filter(|id| id.starts_with("uuid-text")).collect::<Vec<_>>()
    };
    assert_eq!(referencing("documents", "UUID"), reported);
    assert_eq!(referencing("documents", "batch_id"), [""; 0]);
    assert_eq!(referencing("pages", "uuid"), [""; 0]);

    let partition =
        documents(&NATIVE, 100_000.0).with(|fields| fields.tables[0].partition_of = Some("app.all_documents".into()));
    assert_eq!(ids(partition), [""; 0]);
}

#[test]
fn uuids_kept_as_text_are_read_from_their_own_table() {
    for profile in [&NATIVE, &ANY_CASE] {
        let mut elsewhere = documents(profile, 100_000.0).table("pages", |table| table.rows = Some(100_000.0));
        elsewhere = elsewhere.index("pages", "ix_page_uuid", &["uuid"], |_| {});
        assert_eq!(ids(elsewhere), ["uuid-text:app.documents(uuid)"]);
        let archived = documents(profile, 100_000.0).with(|fields| fields.columns[0].schema = "archive".into());
        assert_eq!(ids(archived), [""; 0]);
    }
    let spelled = |profile| documents(profile, 100_000.0).with(|fields| fields.columns[0].table = "Documents".into());
    assert_eq!(ids(spelled(&NATIVE)), [""; 0]);
    assert_eq!(ids(spelled(&ANY_CASE)), ["uuid-text:app.documents(uuid)"]);
    // Two tables whose names differ only in case can't be told apart where case may not matter.
    let twice = |profile| documents(profile, 100_000.0).table("Documents", |table| table.rows = Some(100_000.0));
    assert_eq!(ids(twice(&ANY_CASE)), [""; 0]);
    assert_eq!(ids(twice(&NATIVE)), ["uuid-text:app.documents(uuid)"]);
    let archive = documents(&ANY_CASE, 100_000.0).with(|fields| {
        let mut other = fields.tables[0].clone();
        other.schema = "archive".into();
        fields.tables.push(other);
    });
    assert_eq!(ids(archive), ["uuid-text:app.documents(uuid)"]);
}

/// The one key's finding, and whether it points at the parent table too.
fn judged(scan: ScanFixture) -> (Severity, bool) {
    let [finding] = <[Finding; 1]>::try_from(found(scan)).unwrap();
    let parent = CatalogObjectRef::Table { schema: "app".into(), table: "customers".into() };
    (finding.severity, finding.facts.catalog_refs.contains(&parent))
}

/// Ten days in which the parent took `updates`, `hot` of them on the same page.
fn cold_parent(rows: f64, updates: f64, hot: f64) -> ScanFixture {
    orders(&NATIVE, rows).with(|fields| {
        fields.tables[0].updates = Some(updates);
        fields.tables[0].storage = Some(culprit_model::catalog::TableStorage {
            hot_updates: Some(hot),
            new_page_updates: None,
            fillfactor: None,
            bloat_bytes: None,
            planner_rows: None,
            options: Vec::new(),
            partition_expiry: None,
        });
    })
}

/// An update that moves to another page checks the child again, so it costs what a delete costs.
#[test]
fn a_parent_whose_updates_move_makes_the_missing_index_worse() {
    use Severity::{Low, Medium};
    const BIG: f64 = 1_000_000.0;
    for (rows, updates, hot, expected) in [
        (BIG, 199_998.0, 99_998.0, (Medium, true)),
        (BIG, 199_997.0, 99_998.0, (Low, true)),
        (BIG - 1.0, 199_998.0, 99_998.0, (Low, true)),
        (BIG, 200_000.0, 100_000.0, (Low, false)),
        (BIG, 10_000.0, 0.0, (Low, true)),
        (BIG, 9_999.0, 0.0, (Low, false)),
        (BIG, 200_000.0, -1.0, (Low, false)),
        (BIG, 200_000.0, 200_001.0, (Low, false)),
    ] {
        assert_eq!(judged(cold_parent(rows, updates, hot)), expected, "{rows} rows, {hot} of {updates}");
    }
    let untracked = cold_parent(BIG, 199_998.0, 99_998.0).admit();
    let fields = untracked.base().fields().clone();
    assert_eq!(judged(ScanFixture::of(&PROFILE).with(|own| *own = fields)), (Low, false));
}

/// Where an owner checks these keys only when it is asked to, none of them needs attention first.
#[test]
fn a_key_checked_on_request_stays_low() {
    static ON_REQUEST: EngineAnalysisPolicy = EngineAnalysisPolicy {
        foreign_key_words: ForeignKeyWords {
            opt_in: Some(|keys| t!("check.held_cleanup.summary.tied", count = keys)),
            ..ForeignKeyWords::NONE
        },
        ..EngineAnalysisPolicy::default_for(PROFILE.id)
    };
    let scan = || {
        orders(&PROFILE, 1_000_000.0).with(|fields| {
            fields.tables[0].deletes = Some(1_000.0);
            fields.foreign_keys[0].delete_rule = Some("CASCADE".into());
        })
    };
    assert_eq!(found(scan())[0].severity, Severity::Medium);
    let asked =
        findings_prepared(&scan().admit().with_policies(AnalysisPolicies::new([&ON_REQUEST]).unwrap()), |fixture| {
            let catalog = admitted_catalog(fixture, 10.0);
            run(fixture, &ForeignKeyCheck::bind(catalog, |_| true, fixture.plans(), fixture.policies()))
        });
    assert_eq!(asked[0].severity, Severity::Low);
    assert_eq!(asked[0].caveats, ["Retainers tied at this horizon: 1."]);
}

/// The check runs only when a parent row goes or changes its key. A week without either makes the index one for joins.
#[test]
fn a_quiet_parent_makes_the_finding_less_certain() {
    let quiet = |deletes: Option<f64>, updates: Option<f64>, watched: bool| {
        let key = key(&["customer_id"]);
        parent_quiet(Some((deletes, updates)), &key, watched).map(|quiet| quiet.unchanged)
    };
    assert_eq!(quiet(Some(0.0), Some(0.0), true), Some(true));
    assert_eq!(quiet(Some(0.0), Some(1.0), true), Some(false));
    assert_eq!(quiet(Some(0.0), None, true), Some(false));
    assert_eq!(quiet(Some(1.0), Some(0.0), true), None);
    assert_eq!(quiet(None, Some(0.0), true), None);
    assert_eq!(quiet(Some(0.0), Some(0.0), false), None);

    let confidence = |deletes: Option<f64>| {
        let scan = orders(&PROFILE, 10_000.0).with(|fields| fields.tables[0].deletes = deletes);
        (found(scan.clone())[0].confidence, judged(scan).1)
    };
    assert_eq!(confidence(Some(0.0)), (Confidence::Low, true));
    assert_eq!(confidence(Some(1.0)), (Confidence::High, false));
    assert_eq!(confidence(None), (Confidence::Low, false), "nobody counted its deletes");
}

/// A statement that reads the whole table for one key misses the index, whatever the parent does.
#[test]
fn a_plan_that_shows_the_missing_index_makes_the_finding_certain() {
    let confidence = |deletes: Option<f64>, change: fn(&mut PlanNode)| {
        let plan = read(NodeKind::Scan, change).map(|node| plan_of(ID, node, "app", "orders"));
        let scan = orders(&PROFILE, 10_000.0).with(|fields| fields.tables[0].deletes = deletes);
        found(scan.query("q", BY_CUSTOMER, |query| query.plan = plan))[0].confidence
    };
    for deletes in [None, Some(0.0)] {
        assert_eq!(confidence(deletes, |_| {}), Confidence::High);
        assert_eq!(confidence(deletes, |node| node.table_rows = None), Confidence::Low, "it may keep most rows");
        let unstated = |node: &mut PlanNode| {
            node.table_rows = None;
            node.facts_mut().estimated_rows_unavailable = true;
        };
        assert_eq!(confidence(deletes, unstated), Confidence::High, "this engine's plans never say");
    }
}

/// With so few parents, one key's rows are too large a part of the child for an index to help reading them.
#[test]
fn a_small_parent_matches_too_much_of_its_child() {
    let parents = |rows: Option<f64>| {
        let scan = orders(&PROFILE, 10_000.0).with(|fields| fields.tables[0].rows = rows);
        assert_eq!(judged(scan.clone()).1, !found(scan.clone())[0].caveats.is_empty());
        judged(scan).1
    };
    assert!(parents(Some(1.0 / INDEX_KEEPS_AT_MOST)));
    assert!(!parents(Some(1.0 / INDEX_KEEPS_AT_MOST + 1.0)));
    assert!(parents(Some(1.0)));
    assert!(!parents(Some(0.0)));
    assert!(!parents(None));
}

fn delete_rule(rule: Option<&str>) -> String {
    let scan = orders(&PROFILE, 10_000.0).with(|fields| fields.foreign_keys[0].delete_rule = rule.map(Into::into));
    found(scan)[0].summary.clone()
}

#[test]
fn a_delete_rule_says_what_it_does_to_the_child_rows() {
    assert!(delete_rule(Some("CASCADE")).contains("locks and deletes every matching row"));
    for rule in ["SET NULL", "SET DEFAULT"] {
        assert!(delete_rule(Some(rule)).contains("locks and updates every matching row"), "{rule}");
    }
    for rule in [None, Some("NO ACTION")] {
        assert!(!delete_rule(rule).contains("every matching row"), "{rule:?}");
    }
}

/// Keys on tables of these sizes, beside as many indexed ones.
fn habit(rows: &[Option<f64>], indexed: usize) -> Option<Finding> {
    habit_on(&PROFILE, rows, indexed)
}

fn habit_on(profile: &'static Profile, rows: &[Option<f64>], indexed: usize) -> Option<Finding> {
    let mut scan = ScanFixture::of(profile).table("customers", |table| table.rows = Some(1_000_000.0));
    for (at, rows) in rows.iter().enumerate() {
        let table = format!("t{at}");
        scan = scan.table(&table, |table| table.rows = *rows).foreign_key(&table, "customer_id", "customers", |_| {});
    }
    for at in 0..indexed {
        let table = format!("i{at}");
        scan = scan.table(&table, |_| {}).index(&table, &format!("ix_{at}"), &["customer_id"], |_| {}).foreign_key(
            &table,
            "customer_id",
            "customers",
            |_| {},
        );
    }
    found(scan).into_iter().find(|finding| finding.id.as_str() == "unindexed-fk:schema")
}

const SMALL: Option<f64> = Some(9_999.0);

#[test]
fn three_small_unindexed_keys_in_a_quarter_of_all_are_a_habit() {
    assert!(habit(&[SMALL; 3], 9).is_some());
    assert!(habit(&[SMALL; 3], 10).is_none());
    assert!(habit(&[SMALL; 2], 0).is_none());
    assert!(habit(&[SMALL, SMALL, Some(10_000.0)], 0).is_none(), "a large table has a finding of its own");
}

#[test]
fn a_habit_says_which_keys_it_counted() {
    let all = habit(&[SMALL; 4], 0).unwrap();
    assert!(all.title.starts_with("None of the 4 foreign keys"), "{}", all.title);
    assert!(all.summary.starts_with("All 4 are on tables under 10K rows; they are t0(customer_id)"), "{}", all.summary);
    let some = habit(&[SMALL; 5], 1).unwrap();
    assert!(some.title.starts_with("5 of 6 foreign keys"), "{}", some.title);
    assert!(some.summary.contains("the largest are t0(customer_id)"), "{}", some.summary);

    let elsewhere = |rows: &[Option<f64>]| {
        let summary = habit(rows, 0).unwrap().summary;
        (summary.contains("larger table"), summary.contains("size isn't known"))
    };
    assert_eq!(elsewhere(&[SMALL; 3]), (false, false));
    assert_eq!(elsewhere(&[SMALL, SMALL, SMALL, Some(10_000.0)]), (true, false));
    assert_eq!(elsewhere(&[SMALL, SMALL, SMALL, None]), (false, true));
}

/// A finding says that its fix creates an index only when it comes with the statement for it.
#[test]
fn a_fix_with_a_statement_creates_an_index() {
    let fixes = |profile: &'static Profile| {
        let of_one = found(orders(profile, 10_000.0)).remove(0);
        [of_one, habit_on(profile, &[SMALL; 3], 0).unwrap()]
            .map(|finding| (finding.fix.unwrap().sql.is_some(), finding.facts.fix_kind))
    };
    assert_eq!(fixes(&WRITES_INDEXES), [(true, Some(FixActionKind::CreateIndex)); 2]);
    assert_eq!(fixes(&PROFILE), [(false, None); 2]);
}

#[test]
fn a_habit_counts_the_keys_only_a_filtered_index_leads() {
    let filtered = |filter: Option<&str>, disabled: bool| {
        let mut scan = ScanFixture::healthy().table("customers", |table| table.rows = Some(1_000_000.0));
        for table in ["a", "b", "c", "d"] {
            scan = scan.table(table, |_| {}).foreign_key(table, "customer_id", "customers", |_| {});
        }
        let scan = scan.index("a", "ix_a", &["customer_id"], |index| {
            index.filter = filter.map(Into::into);
            index.is_disabled = disabled;
        });
        let habit = found(scan).into_iter().find(|finding| finding.id.as_str() == "unindexed-fk:schema").unwrap();
        let count = |key: &str| {
            let metric = habit.metrics.iter().find(|metric| metric.key == format!("check.unindexed_fk.metric.{key}"));
            metric.map(|metric| metric.value)
        };
        assert_eq!(count("filtered").is_some(), habit.summary.contains("ix_a"));
        (count("unindexed"), count("filtered").is_some())
    };
    assert_eq!(filtered(Some("status = 'open'"), false), (Some(4.0), true));
    // An index that leaves out only the rows without a key holds every row the check looks for.
    assert_eq!(filtered(Some("([customer_id] IS NOT NULL)"), false), (Some(3.0), false));
    assert_eq!(filtered(None, true), (Some(4.0), false), "a disabled index serves nothing");
}

#[test]
fn a_filter_leaves_out_only_null_keys_when_each_condition_says_so() {
    let columns = ["a".to_owned(), "b".to_owned()];
    for filter in ["(a IS NOT NULL)", "[t].[A] is not null", "(a IS NOT NULL AND \"b\" IS NOT NULL)"] {
        assert!(only_excludes_null_keys(filter, &columns), "{filter}");
    }
    for filter in ["c IS NOT NULL", "a IS NULL", "a IS NOT NULL AND c IS NOT NULL", "a IS NOT NULL AND a > 1"] {
        assert!(!only_excludes_null_keys(filter, &columns), "{filter}");
    }
}

/// A longer key's index serves the shorter one, so only the longer is asked for.
#[test]
fn keys_that_one_index_would_serve_are_reported_once() {
    let missing = |keys: &[ForeignKey]| {
        let fixture = ScanFixture::healthy().admit();
        let catalog = admitted_catalog(&fixture, 10.0);
        let found = catalog.review.unindexed_keys(keys.iter(), |_| true, |_| Some((false, Some(10.0))));
        found.iter().map(|missing| missing.key.columns.join(" ")).collect::<Vec<_>>()
    };
    assert_eq!(missing(&[key(&["a"]), key(&["A", "b"])]), ["A b"]);
    assert_eq!(missing(&[key(&["A", "b"]), key(&["a"])]), ["A b"]);
    assert_eq!(missing(&[key(&["a"]), key(&["A"])]), ["a"]);
    assert_eq!(missing(&[key(&["b"]), key(&["a", "b"])]).len(), 2);
    let elsewhere = |change: fn(&mut ForeignKey)| {
        let mut other = key(&["a", "b"]);
        change(&mut other);
        missing(&[key(&["a"]), other]).len()
    };
    assert_eq!(elsewhere(|_| {}), 1);
    assert_eq!(elsewhere(|key| key.table = "invoices".into()), 2);
    assert_eq!(elsewhere(|key| key.schema = "archive".into()), 2);
}

const BY_CUSTOMER: &str = "SELECT id FROM app.orders WHERE customer_id = 7";

/// The number of statements the finding lists for one statement with this step, and whether the step reads the child
/// for want of the index.
fn listed(profile: &'static Profile, text: &str, node: Option<PlanNode>) -> (usize, bool) {
    let scan = orders(profile, 10_000.0)
        .index("orders", "ix_day", &["day"], |_| {})
        .index("customers", "ix_day", &["day"], |index| index.is_unique = true)
        .index("orders", "ux_day", &["day"], |index| index.is_unique = true)
        .index("orders", "pk_orders", &["id"], |index| index.is_primary_key = true)
        .query("q", text, |query| query.plan = node.map(|node| plan_of(ID, node, "app", "orders")));
    let finding = &found(scan)[0];
    (finding.queries.len(), finding.impact.db_time_share.is_some())
}

fn read(kind: NodeKind, change: impl FnOnce(&mut PlanNode)) -> Option<PlanNode> {
    let mut node = step(kind, 100.0);
    node.table_rows = Some(10_000.0);
    change(&mut node);
    Some(node)
}

#[test]
fn a_statement_without_a_plan_is_listed_when_it_names_the_key() {
    assert_eq!(listed(&PROFILE, BY_CUSTOMER, None), (1, false));
    assert_eq!(listed(&PROFILE, "SELECT id FROM app.orders WHERE day = 7", None), (0, false));
    assert_eq!(listed(&PROFILE, "SELECT id FROM app.invoices WHERE customer_id = 7", None), (0, false));
}

/// This engine's plans leave filters out, so the statement's own words say what the step looked for.
#[test]
fn a_plan_shows_the_child_read_in_full_by_its_key() {
    let slowed = |text: &str, node| listed(&PROFILE, text, node).1;
    let scan = || read(NodeKind::Scan, |_| {});
    for value in ["= 7", "= ?", "= $1", "= 'x'", "= :id", "= @id", "=7", "in (1, 2)", "\" = 7"] {
        let text = format!(
            "SELECT id FROM app.orders WHERE {}customer_id{value}",
            if value.starts_with('"') { "\"" } else { "" }
        );
        let text = text.replace("customer_idin", "customer_id in");
        assert!(slowed(&text, scan()), "{text}");
    }
    for text in [
        "SELECT id FROM app.orders WHERE customer_id = other",
        "SELECT id FROM app.orders WHERE customer_id > 7",
        "SELECT id FROM app.orders WHERE customer_id2 = 7 AND customer_id IS NULL",
        "SELECT id FROM app.orders WHERE old_customer_id = 7 AND customer_id IS NULL",
    ] {
        assert!(!slowed(text, scan()), "{text}");
    }
    assert!(!slowed(BY_CUSTOMER, read(NodeKind::Seek, |_| {})), "a seek that doesn't say past what");
    assert!(slowed(BY_CUSTOMER, read(NodeKind::Scan, |node| node.est_rows = 1_000.0)));
    assert!(!slowed(BY_CUSTOMER, read(NodeKind::Scan, |node| node.est_rows = 1_001.0)), "most rows match");
    let elsewhere = plan_of(ID, scan().unwrap(), "app", "invoices");
    let scan = orders(&PROFILE, 10_000.0).query("q", BY_CUSTOMER, |query| query.plan = Some(elsewhere));
    assert!(found(scan)[0].queries.is_empty());
}

#[test]
fn a_seek_on_another_index_still_looks_through_the_child() {
    let through = |index: &str, seek: Option<&str>, text: &str| {
        let node = read(NodeKind::Seek, |node| {
            node.names.index = Some(culprit_model::SqlIdent::new(index).unwrap());
            node.seek_predicate = seek.map(Into::into);
        });
        listed(&PROFILE, text, node).1
    };
    assert!(through("IX_Day", Some("day = 1"), BY_CUSTOMER));
    assert!(through("ix_day", None, BY_CUSTOMER));
    assert!(!through("ix_day", Some("customer_id = 7"), BY_CUSTOMER), "it seeks by the key");
    assert!(!through("ux_day", Some("day = 1"), BY_CUSTOMER), "a unique index returns one row");
    assert!(!through("pk_orders", Some("id = 1"), BY_CUSTOMER), "so does the primary key");
    assert!(!through("ix_gone", Some("day = 1"), BY_CUSTOMER), "nobody knows that index");
    assert!(!through("ix_day", Some("day = 1"), "SELECT id FROM app.orders WHERE customer_id > 7"));
}

/// Where plans show their filters, the statement's words aren't needed.
#[test]
fn a_shown_filter_says_what_a_step_looked_for() {
    let slowed = |predicate: Option<&str>, seek: Option<&str>, kind| {
        let node = read(kind, |node| {
            node.predicate = predicate.map(Into::into);
            node.seek_predicate = seek.map(Into::into);
            node.names.index = Some(culprit_model::SqlIdent::new("ix_day").unwrap());
        });
        listed(&SHOWS_FILTERS, BY_CUSTOMER, node).1
    };
    assert!(slowed(Some("customer_id > 7"), None, NodeKind::Scan));
    assert!(slowed(None, Some("(Customer_ID = 7)"), NodeKind::Scan));
    assert!(!slowed(Some("day = 1"), None, NodeKind::Scan));
    assert!(!slowed(None, None, NodeKind::Scan));
    assert!(!slowed(None, Some("day = 1"), NodeKind::Seek), "its filter would name the key");
}

/// An index the engine builds for one run is the missing index, when it starts with the key.
#[test]
fn an_index_built_for_one_run_shows_the_missing_one() {
    let built = |columns: &[&str], on_catalog_table: Option<bool>| {
        let node = read(NodeKind::Seek, |node| {
            node.facts_mut().automatic_index = Some(PlanAutomaticIndex {
                on_catalog_table,
                columns: columns.iter().map(|&column| column.into()).collect(),
            });
        });
        listed(&PROFILE, BY_CUSTOMER, node).1
    };
    assert!(built(&["Customer_ID"], Some(true)));
    assert!(built(&["customer_id", "day"], Some(true)));
    assert!(!built(&["day", "customer_id"], Some(true)));
    assert!(!built(&[], Some(true)));
    assert!(!built(&["customer_id"], Some(false)));
    assert!(!built(&["customer_id"], None));
}

/// The share of database time its statements take, from one percent on, ranks the finding and sets how it is checked.
#[test]
fn statements_slowed_by_the_missing_index_weigh_on_the_finding() {
    let weighed = |of_all: f64, windowed: bool| {
        let scan = orders(&PROFILE, 10_000.0)
            .query("q", BY_CUSTOMER, |query| {
                query.plan = read(NodeKind::Scan, |_| {}).map(|node| plan_of(ID, node, "app", "orders"));
                query.total_time_ms = 1_000.0 * of_all;
            })
            .other_work(1_000.0 - 1_000.0 * of_all)
            .workload(|workload| workload.windowed = windowed);
        found(scan).remove(0)
    };
    let light = weighed(0.009, true);
    assert_eq!(light.impact.db_time_share, None);
    assert_eq!(light.queries.len(), 1);
    let heavy = weighed(0.01, true);
    assert_eq!(heavy.impact.db_time_share, Some(0.01));
    assert_eq!(heavy.impact.label_key, "support.impact.share");
    assert!(weighed(0.5, true).impact.score > heavy.impact.score);
    assert_eq!(heavy.verify.len(), 3);
    assert!(!heavy.facts.advice.running_totals_explained);
    assert!(weighed(0.01, false).facts.advice.running_totals_explained);
    let named =
        orders(&PROFILE, 10_000.0).query("q", BY_CUSTOMER, |_| {}).workload(|workload| workload.windowed = false);
    let named = found(named).remove(0);
    assert!(!named.facts.advice.running_totals_explained);
    assert_eq!(named.verify.len(), 1);
}
