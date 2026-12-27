use super::super::fixture::{asked, lookup_of, owner, reader, replies, waiter};
use super::super::recall::tests::text;
use super::super::{RecordedWork, WantedName};
use super::*;
use crate::activity::blocking::BlockingLookup;
use crate::request_work::lock_proof::recorded::{recorded, row};
use crate::row::{NativeRow, Val, replace};
use culprit_model::derived_diagnosis::DerivedLockBasis;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use serde_json::json;

const PROCEDURE: &str = "OBJECT: 5:245575913:0 ";
const BATCH: &str = "ALTER PROCEDURE dbo.close_day AS SELECT 1";

/// What the follow-up reads about an idle session that holds up another one.
#[derive(Clone, Copy)]
struct Read<'a> {
    wait: (&'a str, &'a str),
    /// Its last batch, and the number of the database in which it ran.
    batch: (&'a str, i64),
    /// The procedure that it called, if the text is the one of a procedure.
    called: Option<&'a str>,
    mode: &'a str,
    began_in_it: bool,
    name: Option<&'a str>,
}

const CHANGED: Read<'_> = Read {
    wait: ("LCK_M_SCH_S", PROCEDURE),
    batch: (BATCH, 5),
    called: None,
    mode: "Sch-M",
    began_in_it: false,
    name: Some("dbo.close_day"),
};

async fn taker(read: Read<'_>) -> LockTaker {
    let shown = |text: &str| Val::Text(text.into());
    let waits = replace(&waiter(), &[("wait_type", shown(read.wait.0)), ("wait_resource", shown(read.wait.1))]);
    let sessions = vec![waits, owner()];
    let members = asked(sessions.clone()).await;
    let lookup = BlockingLookup {
        recorded: members.iter().filter_map(RecordedWork::of).collect(),
        ends: ChainEnd::all_in(&members),
        locks: members.iter().filter_map(WantedName::of).collect(),
        ..lookup_of(sessions[0].clone()).await
    };
    let mut look = recorded("8v");
    look["locks"] = json!([{"mode": read.mode, "status": "GRANT", "owner": "TRANSACTION", "owner_id": "123"}]);
    look["look"]["began_in_last_request"] = json!(read.began_in_it);
    let last = replace(
        &text(1, Some(read.batch.0), read.called, Some(&"02".repeat(20))),
        &[("last_database", Val::Int(read.batch.1))],
    );
    let name = read.name.map(|name| {
        NativeRow::of(&[
            ("ordinal", Val::Int(0)),
            ("name", shown(name)),
            ("index_name", Val::Null),
            ("type", shown("P")),
            ("read_at", shown("2026-11-13T11:00:02.1234567Z")),
        ])
    });
    let mut values = replies(vec![], false, false);
    values.extend([Ok(vec![last]), Ok(vec![row(0, &look)]), Ok(name.into_iter().collect())]);
    let mut current = reader(values, CollectionBudget::default());
    let found = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(current.query_count(), 12, "the texts, the lock and the name, as before");
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    found.answers.into_iter().find(|answer| answer.key.session.id == "55").unwrap().lock.unwrap()
}

#[tokio::test]
async fn the_last_batch_is_named_if_it_changes_the_object_that_the_others_wait_for() {
    assert_eq!(taker(CHANGED).await, LockTaker::LastRequestChangesObject);
    let column = Read { batch: ("ALTER TABLE dbo.close_day ADD note int NULL", 5), ..CHANGED };
    assert_eq!(taker(column).await, LockTaker::LastRequestChangesObject);
}

#[tokio::test]
async fn any_other_last_batch_leaves_it_open_which_one_took_the_lock() {
    let table = Read { batch: ("ALTER TABLE dbo.close_day ADD note int NULL", 5), ..CHANGED };
    for (what, read) in [
        ("another object", Read { batch: ("ALTER PROCEDURE dbo.open_day AS SELECT 1", 5), ..CHANGED }),
        ("the same name in another schema", Read { name: Some("app.close_day"), ..CHANGED }),
        (
            "a name that several schemas can have",
            Read { batch: ("ALTER PROCEDURE close_day AS SELECT 1", 5), ..CHANGED },
        ),
        ("the same name in another database", Read { batch: (BATCH, 6), ..CHANGED }),
        ("nobody knows the name", Read { name: None, ..CHANGED }),
        (
            "a call, whose text doesn't show what the procedure changes",
            Read { batch: ("EXEC dbo.new_day", 5), ..CHANGED },
        ),
        (
            "the text of a procedure, which can have been called in the middle of a batch",
            Read {
                batch: ("CREATE PROCEDURE dbo.new_day AS TRUNCATE TABLE dbo.close_day", 5),
                called: Some("new_day"),
                ..CHANGED
            },
        ),
        ("a write, whose trigger can change anything", Read { batch: ("INSERT dbo.releases VALUES(1)", 5), ..CHANGED }),
        ("a statement that changes nothing", Read { batch: ("SELECT 1", 5), ..CHANGED }),
        ("the lock of somebody who writes rows", Read { wait: ("LCK_M_S", PROCEDURE), mode: "IX", ..table }),
    ] {
        let open = LockTaker::Unknown { reason: DerivedUnproven::EarlierStatements };
        assert_eq!(taker(read).await, open, "{what}");
    }
}

#[tokio::test]
async fn a_transaction_that_began_in_the_last_batch_proves_more() {
    let taken = LockTaker::LastRequest { basis: DerivedLockBasis::ServerListed };
    assert_eq!(taker(Read { began_in_it: true, ..CHANGED }).await, taken);
}
