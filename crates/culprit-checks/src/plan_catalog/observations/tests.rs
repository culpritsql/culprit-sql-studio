//! Which catalog facts a plan step may carry, and when a table can be called gone.
use super::*;
use culprit_check_kit::test_support::{
    ScanFixture, plan_of,
    profile::{PROFILE, QUALIFIED_PROFILE},
    step,
};
use culprit_model::{
    PlanProfile, Profile, Roster,
    engine_access::PlanView,
    plan::{NoNativePlanFacts, PlanWire},
};

/// An engine whose plans don't say how many rows a table has.
static ESTIMATES_FROM_CATALOG: Profile =
    Profile { plan: &PlanProfile { logical_table_row_estimates: true, ..*PROFILE.plan }, ..PROFILE };

fn catalog() -> ScanFixture {
    ScanFixture::healthy().table("orders", |_| ()).index("orders", "orders_by_state", &["state"], |_| ())
}

fn read(table: &str, change: impl FnOnce(&mut PlanNode)) -> PlanNode {
    let mut node = plan_of(PROFILE.id.clone(), step(NodeKind::Scan, 10.0), "app", table).root;
    change(&mut node);
    node
}

/// The step as `plan_owner`'s plan shows it with the catalog of a scan of `scan_owner`.
fn marked(
    scan: ScanFixture,
    scan_owner: &'static Profile,
    plan_owner: &'static Profile,
    node: PlanNode,
    stopped: bool,
) -> PlanNode {
    let scan = scan.admit();
    let engine = |profile: &'static Profile| Roster::new([profile], &[]).unwrap().require(profile.id).unwrap();
    let fields = scan.base().fields();
    let context = CatalogContext::new(
        engine(scan_owner),
        scan.policies(),
        &fields.server.database,
        &fields.columns,
        &fields.settings,
        fields.tables.iter().map(|table| (table, [("", ""); 0])),
        fields.indexes.iter().map(|index| SearchIndex::from_catalog(index, KeyLayout::Ordered)),
    );
    let mut plan = plan_of(plan_owner.id.clone(), step(NodeKind::Scan, 10.0), "app", "orders");
    plan.root = node;
    let plan: PlanWire<NoNativePlanFacts> = PlanWire::new(plan).unwrap();
    let view = PlanView::open(&plan, engine(plan_owner).plan_policy()).unwrap();
    context.project_attached(view, None, stopped).unwrap().root.clone()
}

fn local(scan: ScanFixture, node: PlanNode, stopped: bool) -> PlanNode {
    marked(scan, &PROFILE, &PROFILE, node, stopped)
}

#[test]
fn a_scan_shows_the_indexes_its_table_has() {
    let shown = |scan: ScanFixture, node: PlanNode| {
        let indexes = local(scan, node, false).facts().table_indexes.clone();
        indexes.map(|indexes| indexes.into_iter().map(|index| index.name).collect::<Vec<_>>())
    };
    let own = Some(vec!["orders_by_state".to_owned()]);
    assert_eq!(shown(catalog(), read("orders", |_| ())), own);
    assert_eq!(shown(catalog(), read("orders", |node| node.kind = NodeKind::Seek)), None);
    let catalogued = |name: &str| Some(SqlIdent::new(name).unwrap());
    let named = |database: &'static str| {
        read("orders", |node| node.names.relation.as_mut().unwrap().catalog = catalogued(database))
    };
    assert_eq!(shown(catalog(), named("orders")), own, "the scan's own database");
    assert_eq!(shown(catalog(), named("another")), None);
    // A disabled index can't be read, and a table without any has none to show.
    let disabled = catalog().index("orders", "orders_by_day", &["day"], |index| index.is_disabled = true);
    assert_eq!(shown(disabled, read("orders", |_| ())), own);
    let bare = catalog().table("customers", |_| ());
    assert_eq!(shown(bare, read("customers", |_| ())), Some(Vec::new()));
    // No index was read at all, which doesn't mean that the tables have none.
    assert_eq!(shown(ScanFixture::healthy().table("orders", |_| ()), read("orders", |_| ())), None);
}

/// A table is gone only for a statement that stopped, under a name that leaves no doubt.
#[test]
fn a_table_is_gone_only_when_the_full_name_finds_nothing() {
    let gone = |node: PlanNode, stopped| local(catalog(), node, stopped).facts().table_missing.is_some();
    assert!(gone(read("old_orders", |_| ()), true));
    assert!(!gone(read("old_orders", |_| ()), false));
    assert!(!gone(read("orders", |_| ()), true));
    assert!(!gone(read("old_orders", |node| node.names.relation.as_mut().unwrap().schema = None), true));
    let named = |node: &mut PlanNode| {
        node.names.relation.as_mut().unwrap().catalog = Some(SqlIdent::new("orders").unwrap());
    };
    assert!(!gone(read("old_orders", named), true));
    let system = |node: &mut PlanNode| {
        node.names.relation.as_mut().unwrap().schema = Some(SqlIdent::new("information_schema").unwrap());
    };
    assert!(!gone(read("tables", system), true));
    let other = marked(catalog(), &PROFILE, &QUALIFIED_PROFILE, read("old_orders", |_| ()), true);
    assert_eq!(other.facts().table_missing, None, "another engine's plan names another catalog");
}

#[test]
fn a_tables_rows_come_from_the_catalog_only_where_the_plan_has_none() {
    let rows = |owner: &'static Profile, rows: Option<f64>| {
        let scan = ScanFixture::healthy().table("orders", |table| table.rows = rows);
        marked(scan, owner, owner, read("orders", |node| node.table_rows = Some(5.0)), false).table_rows
    };
    assert_eq!(rows(&ESTIMATES_FROM_CATALOG, Some(700.0)), Some(700.0));
    assert_eq!(rows(&ESTIMATES_FROM_CATALOG, Some(0.0)), Some(0.0));
    assert_eq!(rows(&ESTIMATES_FROM_CATALOG, None), None);
    assert_eq!(rows(&PROFILE, Some(700.0)), Some(5.0));
}

#[test]
fn a_partition_names_its_parent_when_only_one_table_can_be_it() {
    let parent = |parents: usize| {
        let mut scan =
            ScanFixture::healthy().table("orders_2026", |table| table.partition_of = Some("app.orders".into()));
        for _ in 0..parents {
            scan = scan.table("orders", |_| ());
        }
        let node = local(scan, read("orders_2026", |_| ()), false);
        node.names.partition_parent.map(|parent| parent.relation.as_str().to_owned())
    };
    assert_eq!(parent(1).as_deref(), Some("orders"));
    assert_eq!(parent(0), None);
}
