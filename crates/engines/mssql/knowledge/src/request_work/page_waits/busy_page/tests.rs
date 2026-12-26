use super::*;
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::activity::CodeIdentity;

fn page(database_id: u32, page_id: u32) -> PageWaitAddress {
    PageWaitAddress { database_id, file_id: 1, page_id }
}

fn owner(object: &str, schema: &str, name: &str, index: Option<&str>) -> PageWaitObject {
    PageWaitObject {
        native: NativeIdentity::new(object),
        schema: schema.into(),
        name: name.into(),
        index_name: index.map(Into::into),
    }
}

fn catalog() -> PageWaitObject {
    owner("34", "sys", "sysschobjs", Some("clst"))
}

/// A procedure whose last statement had ended.
fn procedure(object: &str, name: Option<&str>) -> RequestCode {
    RequestCode {
        identity: CodeIdentity::new(NativeIdentity::new(object)),
        content: CodeContent::module(NativeIdentity::new(object), name.map(Into::into), None),
        phase: CodePhase::Ended,
    }
}

fn waited(code: &RequestCode, waits: u32) -> WaitingCode<'_> {
    WaitingCode { code: Some(code), waits }
}

#[test]
fn the_number_of_a_page_is_enough_if_it_records_free_space() {
    for (number, kind) in [(1, "a PFS"), (2, "a GAM"), (3, "an SGAM"), (8_088, "a PFS")] {
        let content = PageContent::new(page(2, number), None);
        let said = content.explain(&[]).render();
        assert!(said.starts_with(&format!("This page belongs to no table. It is {kind} page:")), "{said}");
        assert_eq!(PageContent::by_number(&format!("2:1:{number}")), Some(content));
        assert!(content.advice().unwrap().render().contains("tempdb data files"), "{number}");
        assert!(PageContent::new(page(5, number), None).advice().is_none(), "that advice is about tempdb");
    }
    for unknown in ["2:1:122", "2:1", "KEY: 7:72057594038845440"] {
        assert!(PageContent::by_number(unknown).is_none(), "{unknown}");
    }
}

#[test]
fn a_page_of_a_system_table_about_temporary_tables_counts_only_in_tempdb() {
    let catalog = catalog();
    let content = PageContent::new(page(2, 122), Some(&catalog));
    assert_eq!(content, PageContent::TemporaryTables(&catalog));
    let advice = content.advice().unwrap().render();
    assert!(advice.contains("CREATE INDEX") && !advice.contains("DROP TABLE"), "{advice}");
    let elsewhere = PageContent::new(page(5, 122), Some(&catalog));
    assert_eq!(elsewhere, PageContent::Table(&catalog));
    assert!(elsewhere.advice().is_none());
    let another = owner("8", "sys", "sysother", None);
    assert_eq!(PageContent::new(page(2, 122), Some(&another)), PageContent::Table(&another));
}

#[test]
fn a_later_read_of_a_tempdb_page_counts_only_for_a_system_table() {
    let (catalog, temporary) = (catalog(), owner("-1201", "dbo", "#work", None));
    assert_eq!(PageContent::read_later(page(2, 122), Some(&catalog)), PageContent::TemporaryTables(&catalog));
    assert_eq!(PageContent::read_later(page(2, 122), Some(&temporary)), PageContent::Unknown);
    assert_eq!(PageContent::new(page(2, 122), Some(&temporary)), PageContent::Table(&temporary));
    let orders = owner("7001", "dbo", "orders", Some("pk_orders"));
    let content = PageContent::read_later(page(5, 122), Some(&orders));
    assert_eq!(content.explain(&[]).render(), "The page belongs to index pk_orders of table dbo.orders.");
    assert_eq!(PageContent::Unknown.explain(&[]).render(), "It isn't known what the page belongs to.");
}

#[test]
fn the_procedures_with_the_most_waits_are_named_with_their_share() {
    let catalog = catalog();
    let content = PageContent::new(page(2, 122), Some(&catalog));
    let codes = [("1", "shop.a"), ("2", "shop.b"), ("3", "shop.c"), ("4", "shop.d")]
        .map(|(object, name)| procedure(object, Some(name)));
    let unnamed = procedure("5", None);
    let waits = [
        waited(&codes[0], 1),
        waited(&codes[1], 20),
        waited(&codes[2], 5),
        waited(&codes[3], 2),
        waited(&codes[1], 10),
        waited(&unnamed, 4),
    ];
    let said = content.explain(&waits).render();
    assert_eq!(
        said,
        "The page belongs to sys.sysschobjs. SQL Server changes this system table whenever a session creates or removes a \
         temporary table. 37 of 42 recorded waits came from shop.b, shop.c and shop.d. Their last statement had already \
         ended. That fits SQL Server cleaning up their temporary tables."
    );
}

#[test]
fn cleaning_up_is_named_only_if_most_waits_look_like_it() {
    let catalog = catalog();
    let ended = procedure("1", Some("shop.a"));
    let unknown = RequestCode { phase: CodePhase::Unknown, ..ended.clone() };
    let batch = RequestCode {
        content: CodeContent::Batch { text: DefinitionPayload::from_redacted_text("SELECT 1".into()) },
        ..ended.clone()
    };
    let explain = |content: PageContent<'_>, code, others| {
        content.explain(&[waited(code, 10), WaitingCode { code: None, waits: others }]).render()
    };
    let content = PageContent::new(page(2, 122), Some(&catalog));
    let cleaning = "cleaning up their temporary tables";
    assert!(explain(content, &ended, 9).contains(cleaning));
    assert!(!explain(content, &ended, 10).contains(cleaning), "half of the waits isn't most of them");
    assert!(!explain(content, &unknown, 0).contains(cleaning), "a statement could still run");
    assert!(!explain(content, &batch, 0).contains(cleaning), "a batch isn't a procedure");
    let orders = owner("7001", "dbo", "orders", None);
    assert!(!explain(PageContent::new(page(5, 122), Some(&orders)), &ended, 0).contains(cleaning));
}
