use super::*;
use crate::outbox::fixture::journal;

/// An input of a connection. Its source is its name.
fn input(tx: &CaptureTx<'_>, place: i64, connection: &str, name: &str, is_diagnosed: bool) {
    tx.db()
        .execute(
            "INSERT INTO diagnostic_inputs(rowid,observation_id,controller_version,parent_json,source_json,connection,
             acknowledged,charged_bytes) VALUES(?1,?2,7,'{}',?2,?3,?4,0)",
            params![place, name, connection, is_diagnosed],
        )
        .unwrap();
}

#[test]
fn a_capture_can_be_a_beginning_until_its_diagnosis_says_that_it_is_none() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let polls = [("first", true), ("quiet", true), ("second", true), ("third", false), ("newest", false)];
    journal
        .with_tx(|tx| {
            for (place, (name, is_diagnosed)) in (1..).zip(polls) {
                input(tx, place, "shop", name, is_diagnosed);
            }
            input(tx, 6, "orders", "elsewhere", false);
            opened_incidents(tx, ["first", "second"])
        })
        .unwrap();
    let found = |connection: &str| journal.with_conn(|conn| openings(conn, connection)).unwrap();
    assert_eq!(found("shop"), ["second", "first", "newest", "third"]);
    assert_eq!(found("orders"), ["elsewhere"]);

    let mut plan = journal.test_conn().prepare(&format!("EXPLAIN QUERY PLAN {OPENINGS}")).unwrap();
    let step: String = plan.query_row(["shop", "1"], |row| row.get(3)).unwrap();
    assert!(step.contains("USING INDEX diagnostic_input_opening (connection=?)"), "{step}");
}
