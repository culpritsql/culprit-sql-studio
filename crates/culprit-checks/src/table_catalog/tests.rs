use super::*;
use culprit_check_kit::test_support::{
    plan_of,
    profile::{ID, PROFILE},
    step,
};
use culprit_model::{
    EngineId,
    plan::{RelationalInput, RelationalInputKind, RelationalInputProvenance},
};

#[test]
fn ambiguous_tables_prove_presence_but_only_a_unique_component_match_selects_a_row() {
    let names = [("a.b", "c"), ("a", "b.c"), ("a", "c"), ("A", "C")];
    let index = TableCatalogIndex::new(names.into_iter().map(|(schema, name)| folded_key(schema, name)));
    let lookup = |schema: Option<&str>, table: &str| index.lookup(schema.map(str::to_owned), table.to_owned());
    assert_eq!(lookup(Some("a.b"), "c"), Some(TableMatch::Unique(0)));
    assert_eq!(lookup(Some("a"), "b.c"), Some(TableMatch::Unique(1)));
    assert_eq!(lookup(None, "c"), Some(TableMatch::Ambiguous));
    assert_eq!(lookup(Some("a"), "c"), Some(TableMatch::Ambiguous));
    assert_eq!(lookup(Some("b"), "c"), None);
}

fn table(name: &str) -> CatalogObjectRef {
    CatalogObjectRef::Table { schema: "app".into(), table: name.into() }
}

fn key(name: &str) -> CatalogObjectRef {
    CatalogObjectRef::ForeignKey { schema: "app".into(), table: name.into(), name: "key".into() }
}

/// A finding belongs to a table when it names one table, or one key whose own table it names.
#[test]
fn a_finding_belongs_to_the_one_table_it_names() {
    assert_eq!(table_reference(&[]), None);
    assert_eq!(table_reference(&[key("lines"), table("orders")]), Some(("app", "orders")));
    assert_eq!(table_reference(&[table("orders"), table("lines")]), None);

    assert_eq!(foreign_key_table(&[table("orders")]), Some(("app", "orders")), "no key at all");
    assert_eq!(foreign_key_table(&[table("orders"), key("lines"), table("lines")]), Some(("app", "lines")));
    assert_eq!(foreign_key_table(&[table("orders"), key("lines")]), None, "the child was never read");
    let two = [key("lines"), key("orders"), table("orders"), table("lines")];
    assert_eq!(foreign_key_table(&two), None);
}

/// A read is attributed only when every step that reads says which table it reads.
#[test]
fn a_read_needs_the_table_of_every_step() {
    const READ: &str = "SELECT id FROM app.orders";
    let tables = |text: &str, edit: fn(&mut PortablePlan)| {
        let mut plan = plan_of(ID, step(NodeKind::Scan, 1.0), "app", "orders");
        let mut other = plan_of(ID, step(NodeKind::Seek, 1.0), "app", "lines").root;
        other.id = 2;
        plan.root.children.push(other);
        edit(&mut plan);
        let found = StatementTables::resolve(text, Some(&plan), &PROFILE)?;
        Some(found.relations().map(|name| name.relation.to_string()).collect::<Vec<_>>())
    };
    assert_eq!(tables(READ, |_| ()).unwrap(), ["orders", "lines"]);
    assert_eq!(tables(READ, |plan| plan.root.children[0].names.relation = None), None);
    let sort = |plan: &mut PortablePlan| {
        let child = &mut plan.root.children[0];
        (child.kind, child.names.relation) = (NodeKind::Sort, None);
    };
    assert_eq!(tables(READ, sort).unwrap(), ["orders"], "a sort reads no table");
    assert_eq!(tables(READ, |plan| plan.root.children[0].kind = NodeKind::Modify), None, "it writes as well");
    let rows_of_the_session = |plan: &mut PortablePlan| {
        let (kind, provenance) = (RelationalInputKind::TemporaryTable, RelationalInputProvenance::NativePlan);
        plan.root.children[0].facts_mut().relational_input = Some(RelationalInput { kind, provenance });
    };
    assert_eq!(tables(READ, rows_of_the_session), None, "a part of its rows is from no table of the catalog");
    assert_eq!(tables("UPDATE app.numbers SET last = 1", |_| ()).unwrap(), ["numbers"]);
    assert_eq!(tables("SELECT id INTO app.copies FROM app.orders", |_| ()), None);
    assert_eq!(tables(READ, |plan| plan.engine = EngineId::from_static("fixture-second")), None);
    assert!(StatementTables::resolve(READ, None, &PROFILE).is_none());
    let mut none = plan_of(ID, step(NodeKind::Sort, 1.0), "app", "orders");
    none.root.names.relation = None;
    assert!(StatementTables::resolve(READ, Some(&none), &PROFILE).is_none());
}

#[test]
fn a_catalog_without_tables_is_empty() {
    assert!(TableCatalogIndex::new(std::iter::empty()).is_empty());
    assert!(!TableCatalogIndex::new([folded_key("App", "Orders")].into_iter()).is_empty());
}
