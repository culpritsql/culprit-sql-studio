use super::*;
use crate::read::test_support::Read;

fn index(table: &str, name: &str) -> Rec {
    Rec::from_values(vec![
        ("table_name", table.into()),
        ("index_name", name.into()),
        ("column_name", "id".into()),
        ("non_unique", 0u64.into()),
        ("index_type", "BTREE".into()),
    ])
}

fn size(table: &str, name: &str, pages: u64) -> Rec {
    Rec::from_values(vec![("t", table.into()), ("i", name.into()), ("pages", pages.into())])
}

fn table_engine(table: &str) -> Rec {
    Rec::from_values(vec![("name", table.into()), ("engine", "InnoDB".into())])
}

fn leaf(table: &str, part: Option<&str>, subpart: Option<&str>, native_key: &str) -> Rec {
    Rec::from_values(vec![
        ("name", table.into()),
        ("part", part.into()),
        ("subpart", subpart.into()),
        ("stats_schema", "shop".into()),
        ("stats_table", native_key.into()),
    ])
}

fn usage(table: &str, name: &str, reads: u64, writes: u64) -> Rec {
    Rec::from_values(vec![
        ("t", table.into()),
        ("i", name.into()),
        ("read_count", reads.into()),
        ("write_count", writes.into()),
    ])
}

#[tokio::test]
async fn index_measurements_keep_case_distinct_tables_and_unambiguous_partitions() {
    let probe = crate::probe::fixture(Flavor::Mysql, true);
    let mut read = Read::with(vec![
        Ok(vec![
            index("Orders", "PRIMARY"),
            index("orders", "PRIMARY"),
            index("orders", "secondary"),
            index("ORDERS", "PRIMARY"),
            index("events", "PRIMARY"),
            index("events", "secondary"),
            index("orders#P#east", "PRIMARY"),
        ]),
        Ok(vec![
            table_engine("Orders"),
            table_engine("orders"),
            table_engine("ORDERS"),
            table_engine("events"),
            table_engine("orders#P#east"),
        ]),
        Ok(vec![
            usage("Orders", "primary", 12, 4),
            usage("orders", "PRIMARY", 0, 3),
            usage("orders", "secondary", 3, 5),
            usage("orders", "secondary", 4, 5),
        ]),
        Ok(vec![
            leaf("Orders", None, None, "Orders"),
            leaf("orders", Some("East"), None, "orders#p#east"),
            leaf("orders", Some("West"), None, "orders#p#west"),
            leaf("ORDERS", None, None, "ORDERS"),
            leaf("events", Some("Active"), Some("Detail"), "events#p#active#sp#detail"),
            leaf("orders#P#east", None, None, "orders#P#east"),
        ]),
        Ok(vec![Rec::from_values(vec![("page", 4096u64.into())])]),
        Ok(vec![
            size("Orders", "PRIMARY", 2),
            size("orders#p#east", "primary", 3),
            size("orders#p#west", "PRIMARY", 5),
            size("orders#p#east", "secondary", 1), // west has no measurement.
            size("ORDERS#p#undeclared", "PRIMARY", 7),
            size("events#p#active#sp#detail", "PRIMARY", 0),
            size("events#p#active#sp#detail", "secondary", 1),
            size("events#p#active#sp#detail", "secondary", 1),
            size("orders#P#east", "PRIMARY", 19),
        ]),
    ]);
    let (mut observed, note) = indexes(&mut read, "shop", &probe).await.unwrap();
    measure_innodb_catalog(&mut read, &probe, &mut [], &mut observed).await;
    assert!(note.is_none());
    assert_eq!(observed.len(), 7);
    let metrics = |table, name| {
        let index = observed.iter().find(|index| index.table == table && index.name == name).unwrap();
        (index.size_bytes, index.reads, index.writes, index.is_clustered)
    };
    assert_eq!(metrics("Orders", "PRIMARY"), (Some(8192.0), Some(12.0), Some(4.0), true));
    assert_eq!(metrics("orders", "PRIMARY"), (Some(32768.0), Some(0.0), Some(3.0), true));
    assert_eq!(metrics("orders", "secondary"), (None, None, None, false));
    assert_eq!(metrics("ORDERS", "PRIMARY"), (None, None, None, true));
    assert_eq!(metrics("orders#P#east", "PRIMARY"), (Some(77824.0), None, None, true));
    assert_eq!(metrics("events", "PRIMARY"), (Some(0.0), None, None, true));
    assert_eq!(metrics("events", "secondary"), (None, None, None, false));
    assert!(read.replies.is_empty());
}

#[tokio::test]
async fn userstat_attributes_an_absent_index_to_zero_only_on_its_observed_table() {
    let mut probe = crate::probe::fixture(Flavor::Mariadb, false);
    probe.userstat = Some(true);
    let mut read = Read::with(vec![
        Ok(vec![index("Orders", "PRIMARY"), index("Orders", "secondary"), index("orders", "PRIMARY")]),
        Ok(vec![]),
        Ok(vec![Rec::from_values(vec![("t", "Orders".into()), ("changed", 4u64.into())])]),
        Ok(vec![Rec::from_values(vec![("t", "Orders".into()), ("i", "PRIMARY".into()), ("rows_read", 7u64.into())])]),
    ]);
    let (observed, note) = indexes(&mut read, "shop", &probe).await.unwrap();
    assert!(note.is_none());
    let counts: Vec<_> =
        observed.iter().map(|index| (index.table.as_str(), index.name.as_str(), index.reads, index.writes)).collect();
    assert_eq!(
        counts,
        [
            ("Orders", "PRIMARY", Some(7.0), Some(4.0)),
            ("Orders", "secondary", Some(0.0), Some(4.0)),
            ("orders", "PRIMARY", None, None),
        ]
    );
}
