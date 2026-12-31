//! The server keeps the SQL of a digest without its values. A read of the counters brings that of the digests that did most.
use super::*;

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn the_counters_bring_the_sql_of_a_leading_statement_without_its_values() {
    use mysql_async::prelude::Queryable;
    const VALUE: &str = "berta@example.com";
    let provider = fixture();
    let mut client = provider.connector.connect(crate::connect::Scope::Database).await.unwrap();
    // The other statements of this database need far less than three seconds.
    for _ in 0..6 {
        client.query_drop(format!("SELECT SLEEP(0.5) AS leading_text FROM dual WHERE 'x'<>'{VALUE}'")).await.unwrap();
    }
    client.disconnect().await.unwrap();

    let (_, read, records) = capture(&provider, MysqlSnapshotKind::StatementCounters).await;
    let [SnapshotScope::Available { unread_texts: None, .. }] = read.scopes.as_slice() else {
        panic!("with its texts")
    };
    let (mut listed, mut shown) = (vec![], vec![]);
    for record in records {
        match record.record {
            MysqlSnapshotRow::StatementCounters(block) => {
                listed.extend(block.samples.into_iter().map(|sample| sample.identity));
            }
            MysqlSnapshotRow::ShownStatements(digests) => shown.extend(digests),
            MysqlSnapshotRow::StatementPopulation(_) => {}
            _ => panic!("another record"),
        }
    }
    assert!(shown.iter().all(|digest| listed.contains(&digest.identity)), "each has its counters");
    let texts: Vec<_> = shown.iter().filter_map(|digest| digest.sql.whole_text()).collect();
    let Some(text) = texts.iter().find(|text| text.contains("leading_text")) else { panic!("{texts:?}") };
    assert!(text.contains("SLEEP") && text.contains('?'), "{text}");
    assert!(texts.iter().all(|text| !text.contains("berta")), "{texts:?}");
}
